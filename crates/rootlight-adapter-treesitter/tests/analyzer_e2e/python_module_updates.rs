//! Exercise the complete original module and conservative augmented-write boundary.
//! Initial lexical identity is independent of runtime values and of the still
//! mandatory exact-use target contract tested separately below.

use super::*;

const ORIGINAL: &[u8] = include_bytes!("../fixtures/python_module_updates/summarize_eval.py");

fn case() -> LanguageCase {
    LanguageCase {
        name: "python",
        path: "written.py",
        frontend: "written-source-regression",
        source: "",
        generated: false,
        body_before: "",
        body_after: "",
    }
}

fn output(bytes: &[u8]) -> AnalysisOutput {
    let provider = Arc::new(provider());
    let case = case();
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
fn python_direct_lambda_calls_keep_the_evaluation_owner_and_target() {
    let source = concat!(
        "result = ((lambda value: value + 1))(2)\n",
        "def apply(index):\n",
        "    direct = (lambda data=4: data * 3)()\n",
        "    return ((lambda option: option),)[index](6)\n",
    );
    let analysis = output(source.as_bytes());
    let document = analysis.document();
    for (text, owner) in [
        ("lambda value: value + 1", EntityKind::Module),
        ("lambda data=4: data * 3", EntityKind::Function),
        ("((lambda option: option),)[index]", EntityKind::Function),
    ] {
        let start = source.find(text).unwrap() as u64;
        let sites: Vec<_> = document
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::CallSite
                    && site.source.span().start_byte() == start
                    && site.source.span().end_byte() == start + text.len() as u64
            })
            .collect();
        let [site] = sites.as_slice() else {
            panic!("expected one call at {text}");
        };
        assert!(
            document
                .entities
                .iter()
                .any(|entity| { Some(entity.id) == site.enclosing && entity.kind == owner })
        );
        let edges: Vec<_> = document
            .relations
            .iter()
            .filter(|edge| {
                edge.subject == RelationEndpoint::Occurrence(site.id)
                    && matches!(
                        edge.predicate,
                        RelationPredicate::Calls | RelationPredicate::DispatchCandidate
                    )
            })
            .collect();
        if text.starts_with("lambda ") {
            let lambda = document
                .entities
                .iter()
                .find(|entity| {
                    entity.kind == EntityKind::Closure
                        && entity.evidence.source.as_ref() == Some(&site.source)
                })
                .unwrap();
            assert_ne!(Some(lambda.id), site.enclosing);
            assert_eq!(
                site.target,
                OccurrenceTarget::Resolved { symbol: lambda.id }
            );
            assert_eq!(edges.len(), 1);
            assert_eq!(edges[0].predicate, RelationPredicate::Calls);
            assert_eq!(edges[0].object, RelationEndpoint::Entity(lambda.id));
        } else {
            assert!(matches!(site.target, OccurrenceTarget::Unresolved { .. }));
            assert!(edges.is_empty());
        }
    }
}

#[test]
fn python_from_import_value_loads_retain_their_lexical_slot() {
    let source = concat!(
        "from supplier import render as apply\n",
        "saved = (apply, holder.apply)\n",
        "class Job:\n",
        "    initial = apply\n",
        "    def perform(self):\n",
        "        return accept(apply)\n",
        "    def shadowed(self, apply):\n",
        "        return refuse(apply)\n",
        "class Derived(Job):\n",
        "    @apply\n",
        "    def extra(self):\n        return 1\n",
        "class Prepared(metaclass=custom):\n",
        "    prepared = apply\n",
        "def generic[Value](value: Value):\n",
        "    return use_generic(apply, value)\n",
        "def rebound[Value](apply: Value):\n",
        "    return use_parameter(apply)\n",
        "values = [apply for item in values]\n",
        "other = [apply for apply in callbacks]\n",
    );
    let analysis = output(source.as_bytes());
    let document = analysis.document();
    let start = (source.find("as apply").unwrap() + 3) as u64;
    let definition = document
        .occurrences
        .iter()
        .find(|site| {
            site.role == OccurrenceRole::Definition
                && site.source.span().start_byte() == start
                && site.source.span().end_byte() == start + 5
        })
        .unwrap();
    let OccurrenceTarget::Resolved { symbol: alias } = definition.target else {
        panic!("one written module import slot");
    };
    for (fragment, prefix, owner, is_import) in [
        ("saved = (apply", "saved = (", EntityKind::Module, true),
        ("initial = apply", "initial = ", EntityKind::Class, true),
        ("accept(apply)", "accept(", EntityKind::Method, true),
        ("refuse(apply)", "refuse(", EntityKind::Method, false),
        ("@apply", "@", EntityKind::Class, true),
        ("prepared = apply", "prepared = ", EntityKind::Class, false),
        (
            "use_generic(apply,",
            "use_generic(",
            EntityKind::Function,
            true,
        ),
        (
            "use_parameter(apply)",
            "use_parameter(",
            EntityKind::Function,
            false,
        ),
        ("values = [apply", "values = [", EntityKind::Closure, true),
        ("other = [apply", "other = [", EntityKind::Closure, false),
    ] {
        let start = (source.find(fragment).unwrap() + prefix.len()) as u64;
        let effects: Vec<_> = document
            .occurrences
            .iter()
            .filter(|site| {
                site.source.span().start_byte() == start
                    && site.source.span().end_byte() == start + 5
            })
            .collect();
        for (role, predicate) in [
            (OccurrenceRole::Read, RelationPredicate::Reads),
            (OccurrenceRole::Reference, RelationPredicate::RefersTo),
        ] {
            let site = effects.iter().find(|site| site.role == role).unwrap();
            assert!(
                document
                    .entities
                    .iter()
                    .any(|entity| { site.enclosing == Some(entity.id) && entity.kind == owner })
            );
            assert_eq!(
                site.target == OccurrenceTarget::Resolved { symbol: alias },
                is_import
            );
            assert_eq!(
                document
                    .relations
                    .iter()
                    .filter(|edge| {
                        edge.predicate == predicate
                            && edge.object == RelationEndpoint::Entity(alias)
                            && edge.evidence.source.as_ref() == Some(&site.source)
                    })
                    .count(),
                usize::from(is_import)
            );
        }
        assert!(effects.iter().all(|site| {
            !matches!(site.role, OccurrenceRole::CallSite | OccurrenceRole::Write)
        }));
    }
}

#[test]
fn python_generic_function_uses_written_local_variables_and_type_parameters() {
    let source = concat!(
        "def measure[Entry](values: list[Entry]):\n",
        "    count = 0\n",
        "    latest: Entry | None = None\n",
        "    for current in values:\n",
        "        count += 1\n",
        "        latest = current\n",
        "    return count, latest, list[Entry]\n",
    );
    let analysis = output(source.as_bytes());
    let document = analysis.document();
    let owner = document
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Function && entity.canonical_name == "measure")
        .unwrap()
        .id;
    for (name, written_use, kind) in [
        ("count", "count, latest", EntityKind::Variable),
        ("latest", "latest, list", EntityKind::Variable),
        ("current", "current\n", EntityKind::Variable),
        ("Entry", "Entry]\n", EntityKind::TypeParameter),
    ] {
        let declaration = document
            .entities
            .iter()
            .find(|entity| {
                entity.kind == kind
                    && entity.canonical_name == name
                    && entity.container == Some(rootlight_ir::ContainerRef::Entity(owner))
            })
            .expect("one written slot in the generic function");
        let start = source
            .find(written_use)
            .unwrap_or_else(|| panic!("missing written use {written_use}"))
            as u64;
        for role in [OccurrenceRole::Reference, OccurrenceRole::Read] {
            let sites: Vec<_> = document
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == role
                        && site.source.span().start_byte() == start
                        && site.source.span().end_byte() == start + name.len() as u64
                })
                .collect();
            let [site] = sites.as_slice() else {
                panic!("expected one {role:?} at {written_use}");
            };
            assert_eq!(site.enclosing, Some(owner), "{role:?} at {written_use}");
            assert_eq!(
                site.target,
                OccurrenceTarget::Resolved {
                    symbol: declaration.id
                },
                "{role:?} at {written_use} with {}",
                site.syntax_kind,
            );
        }
    }
}

#[test]
fn python_generic_subscriptions_retain_the_plain_written_class_origin() {
    let source = concat!(
        "\"\"\"\n>>> example = Model[bool]()\n\"\"\"\n",
        "class Model[Item]:\n",
        "    def demonstrate(self):\n",
        "        \"\"\"\n        >>> example = Model[int]()\n",
        "        >>> Model.__class_getitem__ = classmethod(lambda cls, key: len)\n",
        "        >>> changed = Model[bytes]()\n        \"\"\"\n",
        "def construct[Item]():\n",
        "    return Model[Item]()\n",
        "def shadow(Model):\n",
        "    return Model[str]()\n",
        "class Custom[Other]:\n",
        "    def __class_getitem__(cls, key):\n        return len\n",
        "def choose():\n",
        "    return Custom[int]()\n",
    );
    let analysis = output(source.as_bytes());
    let document = analysis.document();
    let model = document
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Class && entity.canonical_name == "Model")
        .unwrap()
        .id;
    for (head, owner_kind, exact) in [
        ("Model[bool]", EntityKind::Namespace, true),
        ("Model[int]", EntityKind::Namespace, true),
        ("Model[bytes]", EntityKind::Namespace, false),
        ("Model[Item]", EntityKind::Function, true),
        ("Model[str]", EntityKind::Function, false),
        ("Custom[int]", EntityKind::Function, false),
    ] {
        let start = source
            .find(&format!("{head}()"))
            .unwrap_or_else(|| panic!("missing written invocation {head}"))
            as u64;
        let end = start + head.len() as u64;
        let calls: Vec<_> = document
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::CallSite
                    && site.source.span().start_byte() == start
                    && site.source.span().end_byte() == end
            })
            .collect();
        let [call] = calls.as_slice() else {
            panic!("expected one call at {head}");
        };
        assert!(
            document
                .entities
                .iter()
                .any(|entity| Some(entity.id) == call.enclosing && entity.kind == owner_kind),
            "owner at {head}"
        );
        let edges: Vec<_> = document
            .relations
            .iter()
            .filter(|edge| {
                edge.predicate == RelationPredicate::Calls
                    && edge.evidence.source.as_ref() == Some(&call.source)
            })
            .collect();
        if exact {
            assert_eq!(
                call.target,
                OccurrenceTarget::Resolved { symbol: model },
                "target at {head}"
            );
            let [edge] = edges.as_slice() else {
                panic!("expected one invocation edge at {head}");
            };
            assert_eq!(edge.object, RelationEndpoint::Entity(model));
        } else {
            assert!(
                matches!(call.target, OccurrenceTarget::Unresolved { .. }),
                "unproved target at {head}"
            );
            assert!(edges.is_empty(), "unproved edges at {head}");
        }
    }
}

#[test]
fn python_returned_functions_keep_written_targets_and_runtime_negatives() {
    let source = concat!(
        "\"\"\"\n>>> build(1)(0)\n\"\"\"\n",
        "def build(offset):\n",
        "    def apply(value):\n        return value + offset\n",
        "    return apply\n",
        "def ordinary():\n    return build(2)(3)\n",
        "def examples():\n",
        "    \"\"\"\n    >>> build(4)(5)\n",
        "    >>> build.__code__ = other.__code__\n    >>> build(13)(14)\n",
        "    >>> build = other\n    >>> build(6)(7)\n    \"\"\"\n",
        "def shadow(build):\n    return build(8)(9)\n",
        "def choose(flag):\n",
        "    if flag:\n        return other\n",
        "    def apply(value):\n        return value\n",
        "    return apply\n",
        "ambiguous = choose(False)(10)\n",
        "def generator():\n",
        "    def apply(value):\n        return value\n",
        "    yield 11\n    return apply\n",
        "deferred = generator()(12)\n",
    );
    let analysis = output(source.as_bytes());
    let document = analysis.document();
    let binder = (source.find("def apply(value)").unwrap() + "def ".len()) as u64;
    let binding = document
        .occurrences
        .iter()
        .find(|site| {
            site.role == OccurrenceRole::Definition
                && site.source.span().start_byte() == binder
                && site.source.span().end_byte() == binder + "apply".len() as u64
        })
        .unwrap();
    let OccurrenceTarget::Resolved { symbol } = binding.target else {
        panic!("the returned function must have an exact definition")
    };
    for (head, owner_kind, exact) in [
        ("build(1)", EntityKind::Namespace, true),
        ("build(2)", EntityKind::Function, true),
        ("build(4)", EntityKind::Namespace, true),
        ("build(13)", EntityKind::Namespace, false),
        ("build(6)", EntityKind::Namespace, false),
        ("build(8)", EntityKind::Function, false),
        ("choose(False)", EntityKind::Module, false),
        ("generator()", EntityKind::Module, false),
    ] {
        let start = source.find(&format!("{head}(")).unwrap() as u64;
        let end = start + head.len() as u64;
        let calls: Vec<_> = document
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::CallSite
                    && site.source.span().start_byte() == start
                    && site.source.span().end_byte() == end
            })
            .collect();
        let [call] = calls.as_slice() else {
            panic!("expected one written call at {head}")
        };
        assert!(
            document
                .entities
                .iter()
                .any(|entity| { Some(entity.id) == call.enclosing && entity.kind == owner_kind }),
            "owner at {head}"
        );
        let edges: Vec<_> = document
            .relations
            .iter()
            .filter(|edge| {
                edge.predicate == RelationPredicate::Calls
                    && edge.evidence.source.as_ref() == Some(&call.source)
            })
            .collect();
        if exact {
            assert_eq!(
                call.target,
                OccurrenceTarget::Resolved { symbol },
                "target at {head}"
            );
            let [edge] = edges.as_slice() else {
                panic!("expected one invocation edge at {head}")
            };
            assert_eq!(edge.object, RelationEndpoint::Entity(symbol));
        } else {
            assert!(
                matches!(call.target, OccurrenceTarget::Unresolved { .. }),
                "unproved target at {head}"
            );
            assert!(edges.is_empty(), "unproved edges at {head}");
        }
    }
}

#[test]
fn python_local_deletion_preserves_the_lexical_slot_without_dispatch() {
    let source = concat!(
        "def original():\n    return 'module'\n",
        "def cleanup(value):\n",
        "    original = value\n",
        "    observe(original)\n",
        "    del original\n",
        "    return original()\n",
    );
    let analysis = output(source.as_bytes());
    let document = analysis.document();
    let owner = document
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Function && entity.canonical_name == "cleanup")
        .unwrap()
        .id;
    let declaration = source.find("original =").unwrap() as u64;
    let binding = document
        .occurrences
        .iter()
        .find(|site| {
            site.role == OccurrenceRole::Definition
                && site.source.span().start_byte() == declaration
                && site.source.span().end_byte() == declaration + "original".len() as u64
        })
        .expect("written local initialization");
    let OccurrenceTarget::Resolved { symbol } = binding.target else {
        panic!("written initialization lacks its lexical symbol");
    };
    for (fragment, prefix, call) in [
        ("observe(original)", "observe(", false),
        ("return original()", "return ", true),
    ] {
        let start = (source.find(fragment).unwrap() + prefix.len()) as u64;
        let end = start + "original".len() as u64;
        for role in [OccurrenceRole::Reference, OccurrenceRole::Read] {
            let sites: Vec<_> = document
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == role
                        && site.source.span().start_byte() == start
                        && site.source.span().end_byte() == end
                })
                .collect();
            let [site] = sites.as_slice() else {
                panic!("expected exactly one {role:?} at {fragment}");
            };
            assert_eq!(site.enclosing, Some(owner));
            assert_eq!(site.target, OccurrenceTarget::Resolved { symbol });
        }
        let callee = document.occurrences.iter().find(|site| {
            site.role == OccurrenceRole::CallSite
                && site.source.span().start_byte() == start
                && site.source.span().end_byte() == end
        });
        if call {
            assert!(matches!(
                callee.unwrap().target,
                OccurrenceTarget::Unresolved { .. }
            ));
        } else {
            assert!(callee.is_none());
        }
    }
}

#[test]
fn python_from_import_call_witnesses_respect_written_shadowing() {
    let source = concat!(
        "from supplier import render as apply\n",
        "def execute(value):\n",
        "    return apply(value)\n",
        "class Job:\n",
        "    initial = apply(5)\n",
        "    def perform(self, value):\n",
        "        return apply(value + 1)\n",
        "class Typed[Value]:\n",
        "    def perform(self, value: Value):\n",
        "        return apply(value + 2)\n",
        "class Shadowed[apply]:\n",
        "    def perform(self):\n",
        "        return apply(19)\n",
        "results = [apply(item) for item in values]\n",
        "alternatives = [apply(3) for apply in callbacks]\n",
        "def outer(apply):\n",
        "    def inner():\n",
        "        return apply(0)\n",
        "    return inner\n",
    );
    let analysis = output(source.as_bytes());
    let document = analysis.document();
    let alias = (source.find("as apply").unwrap() + 3) as u64;
    let declaration = document
        .occurrences
        .iter()
        .find(|site| {
            site.role == OccurrenceRole::Definition
                && site.source.span().start_byte() == alias
                && site.source.span().end_byte() == alias + 5
        })
        .expect("written local import alias");
    let OccurrenceTarget::Resolved { symbol: local } = declaration.target else {
        panic!("written import alias resolves to its lexical slot");
    };
    for (expression, owner, kind, is_import) in [
        ("apply(value)", "execute", EntityKind::Function, true),
        ("apply(5)", "Job", EntityKind::Class, true),
        ("apply(value + 1)", "perform", EntityKind::Method, true),
        ("apply(value + 2)", "perform", EntityKind::Method, true),
        ("apply(19)", "perform", EntityKind::Method, false),
        ("apply(item)", "<listcomp>", EntityKind::Closure, true),
        ("apply(3)", "<listcomp>", EntityKind::Closure, false),
        ("apply(0)", "inner", EntityKind::Function, false),
    ] {
        let start = source.find(expression).unwrap() as u64;
        let sites: Vec<_> = document
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::CallSite
                    && site.source.span().start_byte() == start
                    && site.source.span().end_byte() == start + 5
            })
            .collect();
        let [site] = sites.as_slice() else {
            panic!("one source call at {expression}");
        };
        assert_eq!(
            site.syntax_kind == "python.from_import_call.call",
            is_import
        );
        assert!(matches!(site.target, OccurrenceTarget::Unresolved { .. }));
        assert!(document.entities.iter().any(|entity| {
            Some(entity.id) == site.enclosing
                && entity.kind == kind
                && entity.canonical_name == owner
        }));
        assert!(!document.relations.iter().any(|edge| {
            edge.predicate == RelationPredicate::Calls
                && edge.evidence.source.as_ref() == Some(&site.source)
        }));
        for role in [OccurrenceRole::Read, OccurrenceRole::Reference] {
            let effects: Vec<_> = document
                .occurrences
                .iter()
                .filter(|effect| effect.role == role && effect.source.span() == site.source.span())
                .collect();
            let [effect] = effects.as_slice() else {
                panic!("one {role:?} at {expression}");
            };
            assert_eq!(effect.enclosing, site.enclosing);
            assert_eq!(
                effect.target == OccurrenceTarget::Resolved { symbol: local },
                is_import
            );
        }
    }
}

#[test]
fn recursive_python_callable_read_preserves_its_normalized_relation_identity() {
    let source =
        "def step(value):\n    if value > 0:\n        return step(value - 1)\n    return value\n";
    let analysis = output(source.as_bytes());
    let document = analysis.document();
    let site_start = source.rfind("step(").unwrap() as u64;
    let read = document
        .occurrences
        .iter()
        .find(|site| {
            site.role == OccurrenceRole::Read
                && site.source.span().start_byte() == site_start
                && site.source.span().end_byte() == site_start + 4
        })
        .expect("written read of the recursive function");
    let owner = read
        .enclosing
        .expect("recursive call runs in its own function");
    assert_eq!(read.target, OccurrenceTarget::Resolved { symbol: owner });
    let mut matching = document.relations.iter().filter(|edge| {
        edge.predicate == RelationPredicate::Reads
            && edge.subject == RelationEndpoint::Entity(owner)
            && edge.object == RelationEndpoint::Entity(owner)
            && edge.evidence.source.as_ref() == Some(&read.source)
    });
    let edge = matching
        .next()
        .expect("recursive caller reads its own callable");
    assert!(matching.next().is_none());
    assert_eq!(
        edge.id,
        rootlight_ir::derive_relation_record_id(edge).unwrap()
    );
}

#[test]
fn python_module_callable_reads_in_first_comprehension_iterables_use_the_outer_scope() {
    let source = concat!(
        "def supply(items):\n    return items\n",
        "initial = [value for value in supply((1, 2))]\n",
        "def build(items):\n",
        "    flattened = {value: value for value in supply(items)}\n",
        "    return (supply() for supply in supply(flattened))\n",
    );
    let analysis = output(source.as_bytes());
    let document = analysis.document();
    let binder = source.find("def supply").unwrap() as u64 + 4;
    let definitions: Vec<_> = document
        .occurrences
        .iter()
        .filter(|site| {
            site.role == OccurrenceRole::Definition
                && site.source.span().start_byte() == binder
                && site.source.span().end_byte() == binder + 6
        })
        .collect();
    let [definition] = definitions.as_slice() else {
        panic!("expected one written definition of supply")
    };
    let OccurrenceTarget::Resolved { symbol: target } = definition.target else {
        panic!("the written function has no symbol")
    };
    assert!(document.entities.iter().any(|entity| {
        entity.id == target
            && entity.kind == EntityKind::Function
            && entity.canonical_name == "supply"
    }));
    for (marker, kind, name) in [
        ("supply((1", EntityKind::Module, None),
        ("supply(items)}", EntityKind::Function, Some("build")),
        ("supply(flattened)", EntityKind::Function, Some("build")),
    ] {
        let start = source.find(marker).unwrap() as u64;
        let owner = document
            .entities
            .iter()
            .find(|entity| {
                entity.kind == kind && name.is_none_or(|name| entity.canonical_name == name)
            })
            .expect("outer evaluation owner")
            .id;
        for role in [OccurrenceRole::Reference, OccurrenceRole::Read] {
            let sites: Vec<_> = document
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == role
                        && site.source.span().start_byte() == start
                        && site.source.span().end_byte() == start + 6
                })
                .collect();
            let [site] = sites.as_slice() else {
                panic!("expected unique {role:?} at {marker}")
            };
            assert_eq!(
                site.target,
                OccurrenceTarget::Resolved { symbol: target },
                "{marker} {role:?}"
            );
            assert_eq!(site.enclosing, Some(owner), "{marker} {role:?}");
        }
    }
    let shadowed = source.find("supply() for").unwrap() as u64;
    assert!(!document.occurrences.iter().any(|site| {
        site.source.span().start_byte() == shadowed
            && site.target == (OccurrenceTarget::Resolved { symbol: target })
    }));
}

#[test]
fn python_written_module_callable_operands_keep_their_lexical_binding() {
    let source = concat!(
        "def define(value):\n    return value\n",
        "handler = define\n",
        "def forward():\n    return consume(define)\n",
        "def shadow(define):\n    return consume(define)\n",
    );
    let analysis = output(source.as_bytes());
    let document = analysis.document();
    let symbol = |kind: EntityKind, name: Option<&str>| {
        document
            .entities
            .iter()
            .find(|entity| {
                entity.kind == kind && name.is_none_or(|name| entity.canonical_name == name)
            })
            .expect("written symbol")
            .id
    };
    let target = symbol(EntityKind::Function, Some("define"));
    let formal = symbol(EntityKind::Parameter, Some("define"));
    for (start, owner, expected) in [
        (
            source.find("handler = define").unwrap() + "handler = ".len(),
            symbol(EntityKind::Module, None),
            target,
        ),
        (
            source.find("consume(define)").unwrap() + "consume(".len(),
            symbol(EntityKind::Function, Some("forward")),
            target,
        ),
        (
            source.rfind("consume(define)").unwrap() + "consume(".len(),
            symbol(EntityKind::Function, Some("shadow")),
            formal,
        ),
    ] {
        let sites: Vec<_> = document
            .occurrences
            .iter()
            .filter(|site| {
                site.source.span().start_byte() == start as u64
                    && site.source.span().end_byte() == (start + "define".len()) as u64
                    && matches!(
                        site.role,
                        OccurrenceRole::Reference
                            | OccurrenceRole::Read
                            | OccurrenceRole::CallSite
                            | OccurrenceRole::Write
                    )
            })
            .collect();
        assert_eq!(sites.len(), 2);
        for role in [OccurrenceRole::Reference, OccurrenceRole::Read] {
            let site = sites
                .iter()
                .find(|site| site.role == role)
                .expect("written operand effect");
            assert_eq!(site.target, OccurrenceTarget::Resolved { symbol: expected });
            assert_eq!(site.enclosing, Some(owner));
        }
    }
}

#[test]
fn python_written_exception_aliases_keep_lexical_identity_and_handler_lifetime() {
    let source = concat!(
        "try:\n    work()\nexcept LookupError as failure:\n    report(failure)\n",
        "report(failure)\n",
        "def scan():\n",
        "    try:\n        work()\n",
        "    except TypeError as issue:\n        warn(issue)\n",
        "    except RuntimeError as issue:\n        record(issue)\n",
        "def scan_group():\n",
        "    try:\n        work()\n",
        "    except* ValueError as problems:\n        save(problems)\n",
    );
    let analysis = output(source.as_bytes());
    let document = analysis.document();
    for (name, owner_name, writes, reads) in [
        (
            "failure",
            None,
            &["as failure"][..],
            &["report(failure"][..],
        ),
        (
            "issue",
            Some("scan"),
            &["TypeError as issue", "RuntimeError as issue"][..],
            &["warn(issue", "record(issue"][..],
        ),
        (
            "problems",
            Some("scan_group"),
            &["as problems"][..],
            &["save(problems"][..],
        ),
    ] {
        let start =
            |marker: &str| (source.find(marker).unwrap() + marker.len() - name.len()) as u64;
        let binder = start(writes[0]);
        let target = definition(document, name, binder, binder + name.len() as u64);
        let owner = document
            .entities
            .iter()
            .find(|entity| {
                owner_name.map_or(entity.kind == EntityKind::Module, |name| {
                    entity.kind == EntityKind::Function && entity.canonical_name == name
                })
            })
            .expect("written handler scope")
            .id;
        assert!(document.entities.iter().any(|entity| {
            entity.id == target
                && entity.container == Some(rootlight_ir::ContainerRef::Entity(owner))
        }));
        let at = |marker, roles: &[OccurrenceRole]| {
            let from = start(marker);
            document
                .occurrences
                .iter()
                .filter(|site| {
                    site.source.span().start_byte() == from
                        && site.source.span().end_byte() == from + name.len() as u64
                        && roles.contains(&site.role)
                })
                .collect::<Vec<_>>()
        };
        for marker in writes {
            let roles = [
                OccurrenceRole::Write,
                OccurrenceRole::Read,
                OccurrenceRole::Reference,
            ];
            let matches = at(marker, &roles);
            let [write] = matches.as_slice() else {
                panic!("expected unique alias write at {marker}")
            };
            assert_eq!(write.role, OccurrenceRole::Write);
            assert_eq!(write.target, OccurrenceTarget::Resolved { symbol: target });
            assert_eq!(write.enclosing, Some(owner));
        }
        for marker in reads {
            for role in [OccurrenceRole::Read, OccurrenceRole::Reference] {
                let matches = at(marker, &[role]);
                let [site] = matches.as_slice() else {
                    panic!("expected {role:?} at {marker}")
                };
                assert_eq!(site.target, OccurrenceTarget::Resolved { symbol: target });
                assert_eq!(site.enclosing, Some(owner));
            }
        }
        if owner_name.is_none() {
            let outside = (source.rfind("report(failure").unwrap() + "report(".len()) as u64;
            assert!(document.occurrences.iter().any(|site| {
                site.source.span().start_byte() == outside
                    && site.role == OccurrenceRole::Read
                    && matches!(site.target, OccurrenceTarget::Unresolved { .. })
            }));
        }
    }
}

#[test]
fn python_match_capture_alternatives_and_parameters_share_the_written_slot() {
    let source = concat!(
        "def classify(value, parameter):\n",
        "    match value:\n",
        "        case (0, item) | (1, item) if inspect(item):\n",
        "            return item\n",
        "        case Event(field=parameter):\n",
        "            return parameter\n",
        "    return parameter\n",
    );
    let analysis = output(source.as_bytes());
    let doc = analysis.document();
    let owner = doc
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Function && entity.canonical_name == "classify")
        .unwrap()
        .id;
    let item_at = source.find("item)").unwrap() as u64;
    let item = definition(doc, "item", item_at, item_at + 4);
    let parameter = doc
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Parameter && entity.canonical_name == "parameter")
        .unwrap()
        .id;
    for (name, marker, prefix, role, target) in [
        ("item", "0, item", "0, ", OccurrenceRole::Write, item),
        ("item", "1, item", "1, ", OccurrenceRole::Write, item),
        (
            "item",
            "inspect(item",
            "inspect(",
            OccurrenceRole::Read,
            item,
        ),
        ("item", "return item", "return ", OccurrenceRole::Read, item),
        (
            "parameter",
            "field=parameter",
            "field=",
            OccurrenceRole::Write,
            parameter,
        ),
        (
            "parameter",
            "return parameter",
            "return ",
            OccurrenceRole::Read,
            parameter,
        ),
    ] {
        let start = (source.find(marker).unwrap() + prefix.len()) as u64;
        let sites: Vec<_> = doc
            .occurrences
            .iter()
            .filter(|site| {
                site.source.span().start_byte() == start
                    && site.source.span().end_byte() == start + name.len() as u64
                    && matches!(
                        site.role,
                        OccurrenceRole::Write | OccurrenceRole::Read | OccurrenceRole::Reference
                    )
            })
            .collect();
        let wanted = if role == OccurrenceRole::Write { 1 } else { 2 };
        assert_eq!(sites.len(), wanted, "authored roles at {marker}");
        for site in sites {
            assert!(
                site.role == role
                    || role == OccurrenceRole::Read && site.role == OccurrenceRole::Reference
            );
            assert_eq!(site.target, OccurrenceTarget::Resolved { symbol: target });
            assert_eq!(site.enclosing, Some(owner));
        }
    }
}

#[test]
fn python_function_annotations_read_the_enclosing_import() {
    let source = concat!(
        "def make():\n",
        "    from collections import Counter as Slot\n",
        "    def typed(value: Slot, fallback: list[Slot] | None = None) -> Slot:\n",
        "        return value\n",
        "    class Different:\n",
        "        Slot = int\n",
        "        def typed(self, value: Slot):\n",
        "            return value\n",
        "    def generic[Slot](value: Slot):\n",
        "        return value\n",
        "    return typed\n",
    );
    let analysis = output(source.as_bytes());
    let doc = analysis.document();
    let binder = (source.find("as Slot").unwrap() + "as ".len()) as u64;
    let target = definition(doc, "Slot", binder, binder + 4);
    let owner = doc
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Function && entity.canonical_name == "make")
        .unwrap()
        .id;
    for (marker, prefix) in [
        ("typed(value: Slot", "typed(value: "),
        ("list[Slot]", "list["),
        ("-> Slot", "-> "),
    ] {
        let start = (source.find(marker).unwrap() + prefix.len()) as u64;
        for role in [OccurrenceRole::Read, OccurrenceRole::Reference] {
            let hits: Vec<_> = doc
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == role
                        && site.source.span().start_byte() == start
                        && site.source.span().end_byte() == start + 4
                })
                .collect();
            let [site] = hits.as_slice() else {
                panic!("expected unique {role:?} at {marker}")
            };
            assert_eq!(site.target, OccurrenceTarget::Resolved { symbol: target });
            assert_eq!(site.enclosing, Some(owner));
        }
    }
    for (marker, prefix) in [
        ("typed(self, value: Slot", "typed(self, value: "),
        ("generic[Slot](value: Slot", "generic[Slot](value: "),
    ] {
        let start = (source.find(marker).unwrap() + prefix.len()) as u64;
        assert!(!doc.occurrences.iter().any(|site| {
            site.source.span().start_byte() == start
                && site.source.span().end_byte() == start + 4
                && site.target == (OccurrenceTarget::Resolved { symbol: target })
        }));
    }
}

#[test]
fn python_function_import_uses_keep_their_lexical_binding() {
    let source = concat!(
        "def make():\n",
        "    from collections import Counter as tally\n",
        "    import json.decoder\n",
        "    class Noise:\n",
        "        def tally(self):\n            return 0\n",
        "        def inner(self):\n",
        "            return tally('bee')\n",
        "    return json.decoder, tally\n",
    );
    let analysis = output(source.as_bytes());
    let document = analysis.document();
    let owner = |name| {
        document
            .entities
            .iter()
            .find(|entity| {
                matches!(entity.kind, EntityKind::Function | EntityKind::Method)
                    && entity.canonical_name == name
            })
            .expect("written evaluation owner")
            .id
    };
    for (name, marker, prefix, uses) in [
        (
            "tally",
            "as tally",
            "as ",
            &[
                ("tally('bee')", "", "inner", true),
                (", tally", ", ", "make", false),
            ][..],
        ),
        (
            "json",
            "import json",
            "import ",
            &[("return json", "return ", "make", false)][..],
        ),
    ] {
        let start = (source.find(marker).unwrap() + prefix.len()) as u64;
        let target = definition(document, name, start, start + name.len() as u64);
        assert!(document.entities.iter().any(|entity| {
            entity.id == target
                && entity.kind == EntityKind::Variable
                && entity.container == Some(rootlight_ir::ContainerRef::Entity(owner("make")))
        }));
        for &(position, prefix, function, invoked) in uses {
            let from = (source.find(position).unwrap() + prefix.len()) as u64;
            let occurrences: Vec<_> = document
                .occurrences
                .iter()
                .filter(|site| {
                    site.source.span().start_byte() == from
                        && site.source.span().end_byte() == from + name.len() as u64
                })
                .collect();
            for role in [OccurrenceRole::Read, OccurrenceRole::Reference] {
                let hits: Vec<_> = occurrences
                    .iter()
                    .filter(|site| site.role == role)
                    .collect();
                let [site] = hits.as_slice() else {
                    panic!("expected unique {role:?} at {position}")
                };
                assert_eq!(site.target, OccurrenceTarget::Resolved { symbol: target });
                assert_eq!(site.enclosing, Some(owner(function)));
            }
            let calls: Vec<_> = occurrences
                .iter()
                .filter(|site| site.role == OccurrenceRole::CallSite)
                .collect();
            assert_eq!(calls.len(), usize::from(invoked));
            if let Some(call) = calls.first() {
                assert_eq!(call.enclosing, Some(owner(function)));
                assert!(matches!(call.target, OccurrenceTarget::Unresolved { .. }));
            }
            assert!(
                occurrences
                    .iter()
                    .all(|site| site.role != OccurrenceRole::Write)
            );
        }
    }
}

#[test]
fn python_captured_callables_keep_the_written_lexical_target() {
    let source = concat!(
        "def factory():\n",
        "    def prepare(value):\n        return value + 1\n",
        "    @decorate\n",
        "    def memo(value):\n        return value\n",
        "    class Worker:\n",
        "        def prepare(self, value):\n            return value\n",
        "        def run(self, value):\n            return memo(prepare(value))\n",
        "    return Worker\n",
    );
    let normalized = output(source.as_bytes());
    let doc = normalized.document();
    let reader = doc
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Method && entity.canonical_name == "run")
        .unwrap()
        .id;
    for (name, definition, call) in [
        ("prepare", "def prepare(value)", "prepare(value))"),
        ("memo", "def memo(value)", "memo(prepare"),
    ] {
        let binding = source.find(definition).unwrap() as u64 + 4;
        let OccurrenceTarget::Resolved { symbol: target } = doc
            .occurrences
            .iter()
            .find(|site| {
                site.role == OccurrenceRole::Definition
                    && site.source.span().start_byte() == binding
                    && site.source.span().end_byte() == binding + name.len() as u64
            })
            .expect("written closure declaration")
            .target
        else {
            panic!("written callable has no symbol")
        };
        let use_start = source.find(call).unwrap() as u64;
        for role in [OccurrenceRole::Reference, OccurrenceRole::Read] {
            let sites: Vec<_> = doc
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == role
                        && site.source.span().start_byte() == use_start
                        && site.source.span().end_byte() == use_start + name.len() as u64
                })
                .collect();
            let [use_site] = sites.as_slice() else {
                panic!("expected exactly one authored {role:?} for {name}")
            };
            assert_eq!(use_site.enclosing, Some(reader));
            assert_eq!(
                use_site.target,
                OccurrenceTarget::Resolved { symbol: target }
            );
        }
    }
}

#[test]
fn python_direct_local_callable_uses_preserve_the_written_slot_and_dispatch() {
    let source = concat!(
        "def factory(flag):\n",
        "    saved_early = future()\n",
        "    def future():\n        return 0\n",
        "    def prepare(value):\n        return value + 1\n",
        "    @decorate\n    def wrapped(value):\n        return value\n",
        "    saved = prepare\n",
        "    if flag:\n",
        "        def branch(value):\n            return value - 1\n",
        "        result = branch(1)\n",
        "    return prepare(2), wrapped(3), branch(4), saved\n",
    );
    let analysis = output(source.as_bytes());
    let document = analysis.document();
    let factory = document
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Function && entity.canonical_name == "factory")
        .expect("outer lexical owner")
        .id;
    for (name, written_use, callable) in [
        ("future", "future()\n", Some(false)),
        ("prepare", "prepare\n", None),
        ("branch", "branch(1)", Some(true)),
        ("prepare", "prepare(2)", Some(true)),
        ("wrapped", "wrapped(3)", Some(false)),
        ("branch", "branch(4)", Some(false)),
    ] {
        let binding = source.find(&format!("def {name}")).expect("written name") as u64 + 4;
        let definition = document
            .occurrences
            .iter()
            .find(|site| {
                site.role == OccurrenceRole::Definition
                    && site.source.span().start_byte() == binding
                    && site.source.span().end_byte() == binding + name.len() as u64
            })
            .expect("written declaration anchor");
        let OccurrenceTarget::Resolved { symbol } = definition.target else {
            panic!("written declaration lacks a symbol");
        };
        let start = source.find(written_use).expect("written use") as u64;
        let end = start + name.len() as u64;
        for (role, predicate) in [
            (OccurrenceRole::Reference, RelationPredicate::RefersTo),
            (OccurrenceRole::Read, RelationPredicate::Reads),
            (OccurrenceRole::CallSite, RelationPredicate::Calls),
        ] {
            let sites: Vec<_> = document
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == role
                        && site.source.span().start_byte() == start
                        && site.source.span().end_byte() == end
                })
                .collect();
            let edges: Vec<_> = document
                .relations
                .iter()
                .filter(|edge| {
                    edge.predicate == predicate
                        && edge.evidence.source.as_ref().is_some_and(|evidence| {
                            evidence.span().start_byte() == start
                                && evidence.span().end_byte() == end
                        })
                })
                .collect();
            if role == OccurrenceRole::CallSite && callable.is_none() {
                assert!(sites.is_empty() && edges.is_empty(), "{written_use}");
                continue;
            }
            let [site] = sites.as_slice() else {
                panic!("expected exactly one {role:?} at {written_use}");
            };
            assert_eq!(site.enclosing, Some(factory), "{role:?} at {written_use}");
            if role == OccurrenceRole::CallSite && callable == Some(false) {
                assert!(
                    matches!(site.target, OccurrenceTarget::Unresolved { .. }),
                    "{written_use}"
                );
                assert!(edges.is_empty(), "{written_use}");
            } else {
                assert_eq!(
                    site.target,
                    OccurrenceTarget::Resolved { symbol },
                    "{role:?} at {written_use}"
                );
                let [edge] = edges.as_slice() else {
                    panic!("expected exactly one {predicate:?} at {written_use}");
                };
                assert_eq!(edge.object, RelationEndpoint::Entity(symbol));
            }
        }
    }
}

#[test]
fn nested_python_functions_read_their_enclosing_assignment_slots() {
    let source = "def speed():\n    return 99\n\ndef run(value):\n    speed: int = value + 1\n    if (limit := value * 2):\n        def forward():\n            class Window:\n                speed = 42\n                def next_value(self):\n                    return speed + limit\n            return Window\n        return forward\n    return None\n\ndef wall():\n    speed = 5\n    def intermediate():\n        speed = 7\n        def reader():\n            return speed\n        return reader\n    return intermediate\n";
    let analysis = output(source.as_bytes());
    let document = analysis.document();
    for (name, definition, binding_owner, prefix, reader) in [
        ("speed", "speed: int", "run", "return ", "next_value"),
        ("limit", "limit :=", "run", "return speed + ", "next_value"),
        ("speed", "speed = 7", "intermediate", "return ", "reader"),
    ] {
        let binding = source.find(definition).unwrap() as u64;
        let reader = document
            .entities
            .iter()
            .find(|entity| {
                entity.canonical_name == reader
                    && matches!(entity.kind, EntityKind::Function | EntityKind::Method)
            })
            .unwrap();
        let owner = document
            .entities
            .iter()
            .find(|entity| {
                entity.canonical_name == binding_owner && entity.kind == EntityKind::Function
            })
            .unwrap();
        let variable = document
            .occurrences
            .iter()
            .find(|site| {
                site.role == OccurrenceRole::Definition
                    && site.source.span().start_byte() == binding
                    && site.source.span().end_byte() == binding + name.len() as u64
            })
            .unwrap();
        let OccurrenceTarget::Resolved { symbol } = variable.target else {
            panic!("written variable lacks a symbol");
        };
        assert!(document.entities.iter().any(|entity| {
            entity.id == symbol
                && entity.kind == EntityKind::Variable
                && entity.container == Some(rootlight_ir::ContainerRef::Entity(owner.id))
        }));
        let reader_start =
            usize::try_from(reader.evidence.source.as_ref().unwrap().span().start_byte()).unwrap();
        let written_read = format!("{prefix}{name}");
        let start = (reader_start
            + source[reader_start..].find(&written_read).unwrap()
            + prefix.len()) as u64;
        for (role, predicate) in [
            (OccurrenceRole::Reference, RelationPredicate::RefersTo),
            (OccurrenceRole::Read, RelationPredicate::Reads),
        ] {
            let mut rows = document.occurrences.iter().filter(|site| {
                site.role == role
                    && site.source.span().start_byte() == start
                    && site.source.span().end_byte() == start + name.len() as u64
            });
            let site = rows.next().expect("written closure read");
            assert!(rows.next().is_none());
            assert_eq!(
                site.target,
                OccurrenceTarget::Resolved { symbol },
                "{role:?} of {name}"
            );
            assert_eq!(site.enclosing, Some(reader.id));
            let subject = if role == OccurrenceRole::Read {
                RelationEndpoint::Entity(reader.id)
            } else {
                RelationEndpoint::Occurrence(site.id)
            };
            assert!(document.relations.iter().any(|edge| {
                edge.predicate == predicate
                    && edge.subject == subject
                    && edge.object == RelationEndpoint::Entity(symbol)
                    && edge.evidence.source.as_ref() == Some(&site.source)
            }));
        }
    }
}

#[test]
fn ordinary_function_locals_keep_distinct_function_owned_definitions() {
    let source = b"def first(seed):\n    value = seed + 1\n    return value\n\ndef second(seed):\n    value = seed + 2\n    return value\n";
    let result = output(source);
    let document = result.document();
    let variables: Vec<_> = document
        .entities
        .iter()
        .filter(|entity| entity.kind == EntityKind::Variable && entity.canonical_name == "value")
        .collect();
    assert_eq!(variables.len(), 2, "each function owns its own local slot");
    assert_ne!(variables[0].id, variables[1].id);
    let mut owners = BTreeSet::new();
    for variable in variables {
        let contains: Vec<_> = document
            .relations
            .iter()
            .filter(|relation| {
                relation.predicate == RelationPredicate::Contains
                    && relation.object == RelationEndpoint::Entity(variable.id)
            })
            .collect();
        assert_eq!(contains.len(), 1);
        let RelationEndpoint::Entity(owner) = contains[0].subject else {
            panic!("a local has a written entity owner")
        };
        assert!(
            document
                .entities
                .iter()
                .any(|entity| { entity.id == owner && entity.kind == EntityKind::Function })
        );
        owners.insert(owner);
        let definitions: Vec<_> = document
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Definition
                    && site.target
                        == OccurrenceTarget::Resolved {
                            symbol: variable.id,
                        }
            })
            .collect();
        assert_eq!(definitions.len(), 1);
        let span = definitions[0].source.span();
        assert_eq!(
            &source[usize::try_from(span.start_byte()).unwrap()
                ..usize::try_from(span.end_byte()).unwrap()],
            b"value"
        );
    }
    assert_eq!(owners.len(), 2);
    let reads: Vec<_> = document
        .occurrences
        .iter()
        .filter(|site| {
            site.role == OccurrenceRole::Reference
                && site.syntax_kind == "python.local_read.reference"
        })
        .collect();
    assert_eq!(reads.len(), 2);
    for site in reads {
        let OccurrenceTarget::Resolved { symbol } = site.target else {
            panic!("the exact native local read must bind to its own variable")
        };
        let local = document
            .entities
            .iter()
            .find(|entity| entity.id == symbol)
            .unwrap();
        assert_eq!(local.kind, EntityKind::Variable);
        let owner = site.enclosing.unwrap();
        assert!(owners.contains(&owner));
        assert_eq!(
            local.container,
            Some(rootlight_ir::ContainerRef::Entity(owner))
        );
        assert_eq!(
            document
                .relations
                .iter()
                .filter(|edge| {
                    edge.predicate == RelationPredicate::RefersTo
                        && edge.subject == RelationEndpoint::Occurrence(site.id)
                        && edge.object == RelationEndpoint::Entity(symbol)
                        && edge.evidence.source.as_ref() == Some(&site.source)
                })
                .count(),
            1
        );
    }
    assert!(!document.skipped_regions.iter().any(|gap| {
        gap.domain == rootlight_ir::FactDomain::Entities
            && gap.detail == "python-assignment-general-binding-and-nonmodule-or-complex-target-identity-unavailable"
    }));
    for domain in [
        rootlight_ir::FactDomain::Occurrences,
        rootlight_ir::FactDomain::Relations,
    ] {
        assert!(document.skipped_regions.iter().any(|gap| {
            gap.domain == domain
                && gap.detail == "python-written-function-local-values-execution-and-reference-binding-unavailable"
        }));
    }
}

#[test]
fn function_local_proof_refuses_competing_binders_and_incomplete_scopes() {
    for source in [
        "def owned():\n    value: int = 1\n    import peer as value\n",
        "def owned():\n    value = 1\n    (value,) += 2\n",
        "def owned():\n    print(value)\n    value = 1\n",
        "def owned(value):\n    value = 1\n",
        "def owned():\n    global value\n    value = 1\n",
        "def owned():\n    nonlocal value\n    value = 1\n",
        "def owned():\n    other = 0\n    nonlocal value\n    value = 1\n    return other\n",
        "def owned():\n    value: int = 1\n    for value in []:\n        pass\n    try:\n        compute()\n    except ValueError as value:\n        pass\n",
        "def outer():\n    def inner():\n        del value\n        return value\n",
        "def owned():\n    value = 1\n    import peer as value\n    return value\n",
        "def owned():\n    value = (\n",
    ] {
        let result = output(source.as_bytes());
        assert!(
            !result.document().entities.iter().any(|entity| {
                entity.kind == EntityKind::Variable
                    && matches!(entity.canonical_name.as_str(), "value" | "other")
            }),
            "unsupported local binder must remain unavailable: {source}"
        );
    }
}

#[test]
fn function_local_deletion_uses_the_written_assignment_anchor() {
    for (source, initializer) in [
        (
            "def owned():\n    value: int = 1\n    value += 2\n    del value\n",
            "value: int",
        ),
        (
            "def outer():\n    def inner():\n        value = 1\n        del value\n        return value\n",
            "value = 1",
        ),
        (
            "def owned():\n    value = 1\n    del value\n    return value\n",
            "value = 1",
        ),
    ] {
        let analysis = output(source.as_bytes());
        let document = analysis.document();
        let start = source.find(initializer).unwrap() as u64;
        let symbol = definition(document, "value", start, start + 5);
        assert_eq!(
            document
                .entities
                .iter()
                .filter(|entity| {
                    entity.kind == EntityKind::Variable && entity.canonical_name == "value"
                })
                .count(),
            1,
        );
        let deletion = (source.find("del value").unwrap() + 4) as u64;
        assert!(document.occurrences.iter().all(|site| {
            site.source.span().start_byte() != deletion
                || !matches!(site.role, OccurrenceRole::Definition | OccurrenceRole::Read)
        }));
        if let Some(position) = source.find("return value") {
            let use_start = (position + "return ".len()) as u64;
            assert!(document.occurrences.iter().any(|site| {
                site.role == OccurrenceRole::Read
                    && site.source.span().start_byte() == use_start
                    && site.source.span().end_byte() == use_start + 5
                    && site.target == OccurrenceTarget::Resolved { symbol }
            }));
        }
    }
}

#[test]
fn repeated_tuple_and_plain_assignments_keep_one_lexical_owner_and_all_writes() {
    let source = "def inspect_pair(data):\n    examine(selected)\n    selected, other = data\n    selected = other\n    data.selected = selected\n    return selected\n";
    let result = output(source.as_bytes());
    let document = result.document();
    let owner = document
        .entities
        .iter()
        .find(|entity| {
            entity.kind == EntityKind::Function && entity.canonical_name == "inspect_pair"
        })
        .expect("authored function owner");
    let first = source.find("selected, other").unwrap() as u64;
    let renamed = source.find("selected = other").unwrap() as u64;
    let target = definition(document, "selected", first, first + 8);
    for start in [first, renamed] {
        let writes: Vec<_> = document
            .occurrences
            .iter()
            .filter(|site| {
                site.source.span().start_byte() == start
                    && site.source.span().end_byte() == start + 8
                    && site.role == OccurrenceRole::Write
            })
            .collect();
        let [write] = writes.as_slice() else {
            panic!("one authored write");
        };
        assert_eq!(write.target, OccurrenceTarget::Resolved { symbol: target });
        assert_eq!(write.enclosing, Some(owner.id));
        assert!(document.relations.iter().any(|edge| {
            edge.predicate == RelationPredicate::Writes
                && edge.subject == RelationEndpoint::Occurrence(write.id)
                && edge.object == RelationEndpoint::Entity(target)
                && edge.evidence.source.as_ref() == Some(&write.source)
        }));
    }
    let member = (source.find(".selected").unwrap() + 1) as u64;
    let writes: Vec<_> = document
        .occurrences
        .iter()
        .filter(|site| {
            site.source.span().start_byte() == member
                && site.source.span().end_byte() == member + 8
                && site.role == OccurrenceRole::Write
        })
        .collect();
    let [write] = writes.as_slice() else {
        panic!("one authored member write");
    };
    assert!(matches!(write.target, OccurrenceTarget::Unresolved { .. }));
    assert_eq!(write.enclosing, Some(owner.id));
    assert!(!document.relations.iter().any(|edge| {
        edge.predicate == RelationPredicate::Writes
            && edge.subject == RelationEndpoint::Occurrence(write.id)
            && edge.object == RelationEndpoint::Entity(target)
    }));
    for start in [
        source.find("selected").unwrap() as u64,
        source.rfind("selected").unwrap() as u64,
    ] {
        certified_reference(
            document,
            target,
            start,
            start + 8,
            "python.local_read.reference",
        );
        let load = document
            .occurrences
            .iter()
            .find(|site| {
                site.source.span().start_byte() == start && site.role == OccurrenceRole::Read
            })
            .expect("authored lexical load");
        assert_eq!(load.target, OccurrenceTarget::Resolved { symbol: target });
        assert_eq!(load.enclosing, Some(owner.id));
    }
}

#[test]
fn python_augmented_local_accesses_share_the_slot_even_before_initialization() {
    let source = "total = 90\n\ndef measure(step, box, early):\n    if early:\n        total += step\n    total = 4\n    (total) *= step\n    box.total += 5\n    return total\n";
    let result = output(source.as_bytes());
    let document = result.document();
    let owner = document
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Function && entity.canonical_name == "measure")
        .expect("authored function owner")
        .id;
    let first = source.find("total += step").unwrap() as u64;
    let slot = definition(document, "total", first, first + 5);
    let at = |start, role, target| {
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
            panic!("one authored {role:?} at {start}, found {}", sites.len());
        };
        assert_eq!(site.enclosing, Some(owner));
        if let Some(symbol) = target {
            assert_eq!(
                site.target,
                OccurrenceTarget::Resolved { symbol },
                "{role:?} at {start} from {}",
                site.syntax_kind
            );
            let (predicate, subject) = if role == OccurrenceRole::Read {
                (RelationPredicate::Reads, RelationEndpoint::Entity(owner))
            } else {
                (
                    RelationPredicate::Writes,
                    RelationEndpoint::Occurrence(site.id),
                )
            };
            assert!(document.relations.iter().any(|edge| {
                edge.predicate == predicate
                    && edge.subject == subject
                    && edge.object == RelationEndpoint::Entity(symbol)
                    && edge.evidence.source.as_ref() == Some(&site.source)
            }));
        } else {
            assert!(matches!(site.target, OccurrenceTarget::Unresolved { .. }));
        }
    };
    let later = (source.find("(total) *= step").unwrap() + 1) as u64;
    for start in [first, later] {
        at(start, OccurrenceRole::Read, Some(slot));
        at(start, OccurrenceRole::Write, Some(slot));
        certified_reference(
            document,
            slot,
            start,
            start + 5,
            "python.local_read.reference",
        );
    }
    at(
        source.find("total = 4").unwrap() as u64,
        OccurrenceRole::Write,
        Some(slot),
    );
    let member = (source.find(".total += 5").unwrap() + 1) as u64;
    at(member, OccurrenceRole::Read, None);
    at(member, OccurrenceRole::Write, None);
    let final_read = source.rfind("total").unwrap() as u64;
    assert!(!document.skipped_regions.iter().any(|gap| {
        [first, later - 1].contains(&gap.source.span().start_byte())
            && gap.detail == "python-augmented-write-value-effects-execution-and-read-target-binding-unavailable"
    }));
    at(final_read, OccurrenceRole::Read, Some(slot));
    certified_reference(
        document,
        slot,
        final_read,
        final_read + 5,
        "python.local_read.reference",
    );
}

#[test]
fn python_repeated_iterator_targets_share_the_written_scope_slot() {
    let source = "item = 100\n\ndef collect(first, second, sink):\n    for item in first(item):\n        sink(item)\n    for item in second:\n        sink(item)\n    return item\n";
    let result = output(source.as_bytes());
    let document = result.document();
    let owner = document
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Function && entity.canonical_name == "collect")
        .expect("authored function owner")
        .id;
    let writes: Vec<_> = source
        .match_indices("for item in")
        .map(|(start, _)| (start + "for ".len()) as u64)
        .collect();
    let slot = definition(document, "item", writes[0], writes[0] + 4);
    assert!(writes.iter().all(|start| {
        !document.occurrences.iter().any(|site| {
            matches!(site.role, OccurrenceRole::Read | OccurrenceRole::Reference)
                && site.source.span().start_byte() == *start
                && site.source.span().end_byte() == *start + 4
        })
    }));
    for (starts, role) in [
        (writes, OccurrenceRole::Write),
        (
            source
                .match_indices("(item)")
                .map(|(start, _)| (start + 1) as u64)
                .chain([source.rfind("item").unwrap() as u64])
                .collect(),
            OccurrenceRole::Read,
        ),
    ] {
        for start in starts {
            let sites: Vec<_> = document
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == role
                        && site.source.span().start_byte() == start
                        && site.source.span().end_byte() == start + 4
                })
                .collect();
            let [site] = sites.as_slice() else {
                panic!("one written {role:?} at {start}");
            };
            assert_eq!(site.target, OccurrenceTarget::Resolved { symbol: slot });
            assert_eq!(site.enclosing, Some(owner));
            let (predicate, subject) = if role == OccurrenceRole::Read {
                certified_reference(
                    document,
                    slot,
                    start,
                    start + 4,
                    "python.local_read.reference",
                );
                (RelationPredicate::Reads, RelationEndpoint::Entity(owner))
            } else {
                (
                    RelationPredicate::Writes,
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
}

#[test]
fn python_repeated_annotated_local_defines_the_slot_without_an_initial_write() {
    let source = "score = 100\n\ndef inspect(values, before):\n    try:\n        score: int\n        if before:\n            observe(score)\n    finally:\n        pass\n    for score in values:\n        score += 1\n    return score\n\ndef parenthesized():\n    (score): int\n    return score\n";
    let result = output(source.as_bytes());
    let document = result.document();
    let first = source.find("score: int").unwrap() as u64;
    let slot = definition(document, "score", first, first + 5);
    let sites_at = |start, role| {
        document
            .occurrences
            .iter()
            .filter(|site| {
                site.role == role
                    && site.source.span().start_byte() == start
                    && site.source.span().end_byte() == start + 5
            })
            .collect::<Vec<_>>()
    };
    for role in [
        OccurrenceRole::Reference,
        OccurrenceRole::Read,
        OccurrenceRole::Write,
    ] {
        assert!(sites_at(first, role).is_empty());
    }
    let parens = (source.find("(score): int").unwrap() + 1) as u64;
    for role in [OccurrenceRole::Definition, OccurrenceRole::Write] {
        assert!(sites_at(parens, role).is_empty());
    }
    let owner = document
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Function && entity.canonical_name == "inspect")
        .expect("authored function owner")
        .id;
    let update = source.find("score += 1").unwrap() as u64;
    let iteration = (source.find("for score in").unwrap() + "for ".len()) as u64;
    let early = (source.find("observe(score)").unwrap() + "observe(".len()) as u64;
    for (starts, role) in [
        ([iteration, update], OccurrenceRole::Write),
        ([early, update], OccurrenceRole::Read),
    ] {
        for start in starts {
            let sites = sites_at(start, role);
            let [site] = sites.as_slice() else {
                panic!("one written {role:?} at {start}");
            };
            assert_eq!(site.target, OccurrenceTarget::Resolved { symbol: slot });
            assert_eq!(site.enclosing, Some(owner));
            let (predicate, subject) = if role == OccurrenceRole::Read {
                certified_reference(
                    document,
                    slot,
                    start,
                    start + 5,
                    "python.local_read.reference",
                );
                (RelationPredicate::Reads, RelationEndpoint::Entity(owner))
            } else {
                (
                    RelationPredicate::Writes,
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
}

#[test]
fn python_local_slots_survive_unrelated_binders_and_dynamic_value_changes() {
    for intervening in [
        "other, peer = [1, 2]",
        "global other\n    other = 3",
        "def inner():\n        return value",
        "other = lambda: value",
        "other = [value for item in []]",
        "locals()",
        "exec('value = 2')",
    ] {
        let source = format!("def owned():\n    value = 1\n    {intervening}\n    return value\n");
        let result = output(source.as_bytes());
        let document = result.document();
        let binder = source.find("value =").unwrap() as u64;
        let read = source.rfind("value").unwrap() as u64;
        let target = definition(document, "value", binder, binder + 5);
        certified_reference(
            document,
            target,
            read,
            read + 5,
            "python.local_read.reference",
        );
    }
}

#[test]
fn python_local_census_refuses_possible_class_private_spelling_collisions() {
    let result = output(
        b"class Owner:\n    def select(self):\n        _Owner__value = 1\n        __value = 2\n        return _Owner__value\n",
    );
    assert!(!result.document().entities.iter().any(|entity| {
        entity.kind == EntityKind::Variable
            && matches!(entity.canonical_name.as_str(), "_Owner__value" | "__value")
    }));
}

#[test]
fn context_targets_and_nested_named_assignments_keep_their_distinct_owners() {
    let source = "class Reader:\n    async def scan(self, manager, rows):\n        async with manager as (pool, *extras):\n            history = [[last for entry in row if (last := entry)] for row in rows]\n        return pool, extras, last\n";
    let result = output(source.as_bytes());
    let document = result.document();
    let function = document
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Method && entity.canonical_name == "scan")
        .expect("written method");
    let inner_start = source.find("[last for").unwrap() as u64;
    let inner = document
        .entities
        .iter()
        .find(|entity| {
            entity.kind == EntityKind::Closure
                && entity
                    .evidence
                    .source
                    .as_ref()
                    .is_some_and(|source| source.span().start_byte() == inner_start)
        })
        .expect("authored inner comprehension");
    for (name, author) in [
        ("pool", function.id),
        ("extras", function.id),
        ("last", inner.id),
    ] {
        let binding = if name == "last" {
            source.find("last :=").unwrap()
        } else {
            source.find(name).unwrap()
        } as u64;
        let end = binding + name.len() as u64;
        let target = definition(document, name, binding, end);
        assert!(document.entities.iter().any(|entity| {
            entity.id == target
                && entity.kind == EntityKind::Variable
                && entity.container == Some(rootlight_ir::ContainerRef::Entity(function.id))
        }));
        let mut writes = document.occurrences.iter().filter(|site| {
            site.role == OccurrenceRole::Write
                && site.source.span().start_byte() == binding
                && site.source.span().end_byte() == end
        });
        let write = writes.next().expect("authored write");
        assert!(writes.next().is_none());
        assert_eq!(write.target, OccurrenceTarget::Resolved { symbol: target });
        assert_eq!(write.enclosing, Some(author));
        assert!(document.relations.iter().any(|edge| {
            edge.predicate == RelationPredicate::Writes
                && edge.subject == RelationEndpoint::Occurrence(write.id)
                && edge.object == RelationEndpoint::Entity(target)
                && edge.evidence.source.as_ref() == Some(&write.source)
        }));
        let read = source.rfind(name).unwrap() as u64;
        certified_reference(
            document,
            target,
            read,
            read + name.len() as u64,
            "python.local_read.reference",
        );
        if name == "last" {
            let projection = inner_start + 1;
            certified_reference(
                document,
                target,
                projection,
                projection + name.len() as u64,
                "python.enclosing_assignment_read.reference",
            );
            let read = document
                .occurrences
                .iter()
                .find(|site| {
                    site.source.span().start_byte() == projection
                        && site.role == OccurrenceRole::Read
                })
                .expect("written comprehension result load");
            assert_eq!(read.target, OccurrenceTarget::Resolved { symbol: target });
            assert_eq!(read.enclosing, Some(inner.id));
            assert!(document.relations.iter().any(|edge| {
                edge.predicate == RelationPredicate::Reads
                    && edge.subject == RelationEndpoint::Entity(inner.id)
                    && edge.object == RelationEndpoint::Entity(target)
                    && edge.evidence.source.as_ref() == Some(&read.source)
            }));
        }
    }
}

#[test]
fn named_expressions_in_invalid_comprehension_scopes_do_not_certify_an_outer_slot() {
    for source in [
        "def scan(rows):\n    return [(value := 1) for value in rows]\n",
        "def scan(rows):\n    return [entry for entry in (value := rows)]\n",
        "class Reader:\n    names = [(value := entry) for entry in []]\n",
    ] {
        let result = output(source.as_bytes());
        let position = source.find("value :=").unwrap() as u64;
        assert!(!result.document().occurrences.iter().any(|site| {
            site.source.span().start_byte() == position
                && site.source.span().end_byte() == position + 5
                && matches!(
                    site.role,
                    OccurrenceRole::Definition | OccurrenceRole::Write
                )
                && matches!(site.target, OccurrenceTarget::Resolved { .. })
        }));
    }
}

#[test]
fn module_context_bindings_keep_the_file_owner_and_refuse_a_read_before_the_write() {
    let source = "def previous(item):\n    return item\n\ninspect(item)\nif enabled:\n    with open_scope() as item:\n        save(item)\nif (number := get_number()):\n    report(number)\n";
    let result = output(source.as_bytes());
    let document = result.document();
    let module = document
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Module)
        .expect("written file module");
    let early = (source.find("inspect(item)").unwrap() + "inspect(".len()) as u64;
    let reference = document
        .occurrences
        .iter()
        .find(|site| {
            site.source.span().start_byte() == early && site.role == OccurrenceRole::Reference
        })
        .expect("written initial read");
    assert!(matches!(
        reference.target,
        OccurrenceTarget::Unresolved { .. }
    ));
    for (name, binder, read) in [
        (
            "item",
            source.find("as item").unwrap() + "as ".len(),
            source.find("save(item)").unwrap() + "save(".len(),
        ),
        (
            "number",
            source.find("number :=").unwrap(),
            source.find("report(number)").unwrap() + "report(".len(),
        ),
    ] {
        let target = definition(document, name, binder as u64, (binder + name.len()) as u64);
        assert!(document.entities.iter().any(|entity| {
            entity.id == target
                && entity.container == Some(rootlight_ir::ContainerRef::Entity(module.id))
        }));
        let write = document
            .occurrences
            .iter()
            .find(|site| {
                site.source.span().start_byte() == binder as u64
                    && site.source.span().end_byte() == (binder + name.len()) as u64
                    && site.role == OccurrenceRole::Write
            })
            .expect("written module effect");
        assert_eq!(write.target, OccurrenceTarget::Resolved { symbol: target });
        assert_eq!(write.enclosing, Some(module.id));
        certified_reference(
            document,
            target,
            read as u64,
            (read + name.len()) as u64,
            "python.module_context_read.reference",
        );
        let load = document
            .occurrences
            .iter()
            .find(|site| {
                site.source.span().start_byte() == read as u64
                    && site.source.span().end_byte() == (read + name.len()) as u64
                    && site.role == OccurrenceRole::Read
            })
            .expect("written module load");
        assert_eq!(load.target, OccurrenceTarget::Resolved { symbol: target });
        assert_eq!(load.enclosing, Some(module.id));
    }
}

#[test]
fn direct_module_assignments_bind_writes_and_subsequent_loads() {
    for (name, value) in [("limit", "compute()"), ("length", "range(3)")] {
        let source = format!(
            "check({name})\ntry:\n    execute()\nexcept LookupError:\n    pass\n{name} = {value}\nverify({name})\ndef snapshot(value={name}):\n    return value\ncaptured = [entry for entry in {name}]\nlast = object.{name}\n"
        );
        let result = output(source.as_bytes());
        let document = result.document();
        let module = document
            .entities
            .iter()
            .find(|entity| entity.kind == EntityKind::Module)
            .expect("written file module");
        let binding = source.find(&format!("{name} = ")).unwrap() as u64;
        let width = name.len() as u64;
        let target = definition(document, name, binding, binding + width);
        let later = (source.find("verify(").unwrap() + "verify(".len()) as u64;
        let default = (source.find("snapshot(value=").unwrap() + "snapshot(value=".len()) as u64;
        let iterable = (source.find("entry in ").unwrap() + "entry in ".len()) as u64;
        for start in [later, default, iterable] {
            certified_reference(
                document,
                target,
                start,
                start + width,
                "python.module_context_read.reference",
            );
        }
        for (start, role, predicate) in [
            (binding, OccurrenceRole::Write, RelationPredicate::Writes),
            (later, OccurrenceRole::Read, RelationPredicate::Reads),
            (default, OccurrenceRole::Read, RelationPredicate::Reads),
            (iterable, OccurrenceRole::Read, RelationPredicate::Reads),
        ] {
            let sites: Vec<_> = document
                .occurrences
                .iter()
                .filter(|site| {
                    site.source.span().start_byte() == start
                        && site.source.span().end_byte() == start + width
                        && site.role == role
                })
                .collect();
            assert_eq!(sites.len(), 1);
            let site = sites[0];
            assert_eq!(site.target, OccurrenceTarget::Resolved { symbol: target });
            assert_eq!(site.enclosing, Some(module.id));
            let subject = if role == OccurrenceRole::Write {
                RelationEndpoint::Occurrence(site.id)
            } else {
                RelationEndpoint::Entity(module.id)
            };
            assert!(document.relations.iter().any(|edge| {
                edge.predicate == predicate
                    && edge.subject == subject
                    && edge.object == RelationEndpoint::Entity(target)
                    && edge.evidence.source.as_ref() == Some(&site.source)
            }));
        }
        let early = "check(".len() as u64;
        let member = (source.find("object.").unwrap() + "object.".len()) as u64;
        for start in [early, member] {
            assert!(!document.occurrences.iter().any(|site| {
                site.source.span().start_byte() == start
                    && site.source.span().end_byte() == start + width
                    && site.target == (OccurrenceTarget::Resolved { symbol: target })
            }));
        }
    }
}

#[test]
fn module_annotations_with_values_bind_reads_and_value_writes() {
    for (source, name, before_use) in [
        (
            "setting: int = 17\nunwritten: int\ndef inspect(limit=setting):\n    return limit\n",
            "setting",
            "limit=",
        ),
        (
            "options: tuple[int, ...] = (2, 5)\nunwritten: int\nresult = [option for option in options]\n",
            "options",
            "option in ",
        ),
    ] {
        let output = output(source.as_bytes());
        let document = output.document();
        let owner = document
            .entities
            .iter()
            .find(|entity| entity.kind == EntityKind::Module)
            .unwrap();
        let width = name.len() as u64;
        let target = definition(document, name, 0, width);
        let use_site = (source.find(before_use).unwrap() + before_use.len()) as u64;
        certified_reference(
            document,
            target,
            use_site,
            use_site + width,
            "python.module_context_read.reference",
        );
        for (start, role, predicate) in [
            (0, OccurrenceRole::Write, RelationPredicate::Writes),
            (use_site, OccurrenceRole::Read, RelationPredicate::Reads),
        ] {
            let mut sites = document.occurrences.iter().filter(|site| {
                site.source.span().start_byte() == start
                    && site.source.span().end_byte() == start + width
                    && site.role == role
            });
            let site = sites.next().unwrap();
            assert!(sites.next().is_none());
            assert_eq!(site.target, OccurrenceTarget::Resolved { symbol: target });
            assert_eq!(site.enclosing, Some(owner.id));
            let subject = if role == OccurrenceRole::Write {
                RelationEndpoint::Occurrence(site.id)
            } else {
                RelationEndpoint::Entity(owner.id)
            };
            assert!(document.relations.iter().any(|edge| {
                edge.predicate == predicate
                    && edge.subject == subject
                    && edge.object == RelationEndpoint::Entity(target)
                    && edge.evidence.source.as_ref() == Some(&site.source)
            }));
        }
        let annotation = source.find("unwritten").unwrap() as u64;
        assert!(!document.occurrences.iter().any(|site| {
            site.source.span().start_byte() == annotation && site.role == OccurrenceRole::Write
        }));
    }
}

#[test]
fn module_bindings_survive_generic_headers_and_function_local_namespace_reads() {
    let source = "from typing import TypeVar\n\nItem = TypeVar('Item')\nversion = '2'\n\nclass Wrapped[Item](tuple[Item]):\n    pass\n\nclass Consumer(tuple[Item]):\n    pass\n\ndef inspect(value):\n    return list(locals().values())\n\nshow(version)\n";
    let result = output(source.as_bytes());
    let document = result.document();
    let module = document
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Module)
        .expect("written module");
    for (name, prefix, anchor) in [
        ("Item", "Item = ", "class Consumer(tuple["),
        ("version", "version = ", "show("),
    ] {
        let binding = source.find(prefix).unwrap() as u64;
        let use_site = (source.find(anchor).unwrap() + anchor.len()) as u64;
        let width = name.len() as u64;
        let slot = definition(document, name, binding, binding + width);
        for (start, role) in [
            (binding, OccurrenceRole::Write),
            (use_site, OccurrenceRole::Read),
            (use_site, OccurrenceRole::Reference),
        ] {
            let mut rows = document.occurrences.iter().filter(|site| {
                site.source.span().start_byte() == start
                    && site.source.span().end_byte() == start + width
                    && site.role == role
            });
            let site = rows
                .next()
                .unwrap_or_else(|| panic!("missing {role:?} of {name}"));
            assert!(rows.next().is_none());
            assert_eq!(site.target, OccurrenceTarget::Resolved { symbol: slot });
            assert_eq!(site.enclosing, Some(module.id));
        }
        if name == "Item" {
            let own_header = (source.find("class Wrapped[Item](tuple[").unwrap()
                + "class Wrapped[Item](tuple[".len()) as u64;
            assert!(!document.occurrences.iter().any(|site| {
                site.source.span().start_byte() == own_header
                    && site.source.span().end_byte() == own_header + width
                    && site.target == (OccurrenceTarget::Resolved { symbol: slot })
            }));
        }
    }

    let mutation = "version = '2'\ndef replace():\n    globals()['version'] = '3'\nshow(version)\n";
    let result = output(mutation.as_bytes());
    let document = result.document();
    let load = mutation.rfind("version").unwrap() as u64;
    assert!(!document.occurrences.iter().any(|site| {
        site.source.span().start_byte() == load
            && site.source.span().end_byte() == load + 7
            && matches!(site.role, OccurrenceRole::Read | OccurrenceRole::Reference)
            && matches!(site.target, OccurrenceTarget::Resolved { .. })
    }));
}

#[test]
fn generic_parameter_annotations_keep_their_type_binding_when_the_module_uses_the_same_name() {
    let source = "Item = object()\ndef choose[Item](values: list[Item]):\n    return values\n";
    let output = output(source.as_bytes());
    let document = output.document();
    let module_slot = definition(document, "Item", 0, 4);
    let written_type = (source.find("choose[").unwrap() + "choose[".len()) as u64;
    let mut definitions = document.occurrences.iter().filter(|site| {
        site.source.span().start_byte() == written_type
            && site.source.span().end_byte() == written_type + 4
            && site.role == OccurrenceRole::Definition
    });
    let OccurrenceTarget::Resolved {
        symbol: parameter_type,
    } = definitions.next().expect("written type parameter").target
    else {
        panic!("written type parameter must have a symbol");
    };
    assert!(definitions.next().is_none());
    assert!(
        document.entities.iter().any(|entity| {
            entity.id == parameter_type && entity.kind == EntityKind::TypeParameter
        })
    );
    let start = (source.find("list[").unwrap() + "list[".len()) as u64;
    let mut uses = document.occurrences.iter().filter(|site| {
        site.source.span().start_byte() == start
            && site.source.span().end_byte() == start + 4
            && site.role == OccurrenceRole::TypeUse
    });
    let use_site = uses.next().expect("written parameter annotation");
    assert!(uses.next().is_none());
    assert_eq!(
        use_site.target,
        OccurrenceTarget::Resolved {
            symbol: parameter_type
        }
    );
    assert!(document.relations.iter().any(|edge| {
        edge.predicate == RelationPredicate::UsesType
            && edge.subject == RelationEndpoint::Occurrence(use_site.id)
            && edge.object == RelationEndpoint::Entity(parameter_type)
            && edge.evidence.source.as_ref() == Some(&use_site.source)
    }));
    assert!(!document.occurrences.iter().any(|site| {
        site.source.span().start_byte() == start
            && site.source.span().end_byte() == start + 4
            && site.target
                == (OccurrenceTarget::Resolved {
                    symbol: module_slot,
                })
    }));
}

#[test]
fn direct_module_initializer_keeps_the_write_for_an_explicit_global_slot() {
    let source = "factor = 3\ndef observed():\n    global factor\n    return factor\n";
    let result = output(source.as_bytes());
    let document = result.document();
    let slot = definition(document, "factor", 0, 6);
    let module = document
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Module)
        .expect("written module");
    let mut writes = document.occurrences.iter().filter(|site| {
        site.source.span().start_byte() == 0
            && site.source.span().end_byte() == 6
            && site.role == OccurrenceRole::Write
    });
    let write = writes.next().expect("written module initializer");
    assert!(writes.next().is_none());
    assert_eq!(write.target, OccurrenceTarget::Resolved { symbol: slot });
    assert_eq!(write.enclosing, Some(module.id));
    assert!(document.relations.iter().any(|edge| {
        edge.predicate == RelationPredicate::Writes
            && edge.subject == RelationEndpoint::Occurrence(write.id)
            && edge.object == RelationEndpoint::Entity(slot)
            && edge.evidence.source.as_ref() == Some(&write.source)
    }));
    let global_name = (source.find("global ").unwrap() + "global ".len()) as u64;
    assert!(document.occurrences.iter().any(|site| {
        site.source.span().start_byte() == global_name
            && site.source.span().end_byte() == global_name + 6
            && site.role == OccurrenceRole::Reference
            && site.target == (OccurrenceTarget::Resolved { symbol: slot })
    }));
}

#[test]
fn reassigned_parameters_keep_the_written_formal_for_each_lexical_effect() {
    let source = "def scale(units, holder):\n    units = 3\n    units += 2\n    holder.units = 5\n    return units\n";
    let result = output(source.as_bytes());
    let document = result.document();
    let owner = document
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Function && entity.canonical_name == "scale")
        .expect("written function");
    let slot = document
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Parameter && entity.canonical_name == "units")
        .expect("written parameter");
    let plain = source.find("units =").unwrap() as u64;
    let augmented = source.find("units +=").unwrap() as u64;
    let member = (source.find("holder.units").unwrap() + "holder.".len()) as u64;
    let returned = (source.find("return units").unwrap() + "return ".len()) as u64;
    for (offset, role, predicate) in [
        (plain, OccurrenceRole::Write, RelationPredicate::Writes),
        (augmented, OccurrenceRole::Write, RelationPredicate::Writes),
        (augmented, OccurrenceRole::Read, RelationPredicate::Reads),
        (
            augmented,
            OccurrenceRole::Reference,
            RelationPredicate::RefersTo,
        ),
        (returned, OccurrenceRole::Read, RelationPredicate::Reads),
    ] {
        let mut matches = document.occurrences.iter().filter(|site| {
            site.source.span().start_byte() == offset
                && site.source.span().end_byte() == offset + 5
                && site.role == role
        });
        let site = matches
            .next()
            .unwrap_or_else(|| panic!("missing {role:?} at {offset}"));
        assert!(matches.next().is_none());
        assert_eq!(site.target, OccurrenceTarget::Resolved { symbol: slot.id });
        assert_eq!(site.enclosing, Some(owner.id));
        let subject = if role == OccurrenceRole::Read {
            RelationEndpoint::Entity(owner.id)
        } else {
            RelationEndpoint::Occurrence(site.id)
        };
        assert!(document.relations.iter().any(|edge| {
            edge.predicate == predicate
                && edge.subject == subject
                && edge.object == RelationEndpoint::Entity(slot.id)
                && edge.evidence.source.as_ref() == Some(&site.source)
        }));
    }
    assert!(!document.occurrences.iter().any(|site| {
        site.source.span().start_byte() == plain
            && site.source.span().end_byte() == plain + 5
            && matches!(site.role, OccurrenceRole::Read | OccurrenceRole::Reference)
    }));
    assert!(!document.occurrences.iter().any(|site| {
        site.source.span().start_byte() == member
            && site.source.span().end_byte() == member + 5
            && site.target == (OccurrenceTarget::Resolved { symbol: slot.id })
    }));
}

#[test]
fn nested_python_functions_read_outer_formals_through_intervening_scopes() {
    let source = "def rate():\n    return 0\ndef outer(rate):\n    class Holder:\n        rate = 7\n        def measure(self):\n            scratch = rate + 1\n            return scratch\n    def shadow(rate):\n        return rate\n    def forwarded():\n        def inner():\n            return rate(2)\n        return inner\n    return Holder, shadow, forwarded\n";
    let result = output(source.as_bytes());
    let document = result.document();
    let mut formal = std::collections::BTreeMap::new();
    for owner_name in ["outer", "shadow"] {
        let owner = document
            .entities
            .iter()
            .find(|entity| {
                entity.kind == EntityKind::Function && entity.canonical_name == owner_name
            })
            .expect("written parameter owner");
        let parameter = document
            .entities
            .iter()
            .find(|entity| {
                entity.kind == EntityKind::Parameter
                    && entity.canonical_name == "rate"
                    && entity.container == Some(rootlight_ir::ContainerRef::Entity(owner.id))
            })
            .expect("written rate parameter");
        formal.insert(owner_name, parameter.id);
    }
    for (marker, prefix, owner_name, binder) in [
        ("scratch = rate", "scratch = ", "measure", "outer"),
        ("return rate(2)", "return ", "inner", "outer"),
        ("return rate\n", "return ", "shadow", "shadow"),
    ] {
        let start = (source.find(marker).unwrap() + prefix.len()) as u64;
        let owner = document
            .entities
            .iter()
            .find(|entity| {
                entity.canonical_name == owner_name
                    && matches!(entity.kind, EntityKind::Function | EntityKind::Method)
            })
            .expect("written reader");
        for (role, predicate) in [
            (OccurrenceRole::Reference, RelationPredicate::RefersTo),
            (OccurrenceRole::Read, RelationPredicate::Reads),
        ] {
            let mut rows = document.occurrences.iter().filter(|site| {
                site.source.span().start_byte() == start
                    && site.source.span().end_byte() == start + 4
                    && site.role == role
            });
            let site = rows.next().expect("written capture access");
            assert!(rows.next().is_none());
            assert_eq!(
                site.target,
                OccurrenceTarget::Resolved {
                    symbol: formal[binder]
                },
                "{role:?} in {owner_name} came from {}",
                site.syntax_kind
            );
            assert_eq!(site.enclosing, Some(owner.id));
            let subject = if role == OccurrenceRole::Read {
                RelationEndpoint::Entity(owner.id)
            } else {
                RelationEndpoint::Occurrence(site.id)
            };
            assert!(document.relations.iter().any(|edge| {
                edge.predicate == predicate
                    && edge.subject == subject
                    && edge.object == RelationEndpoint::Entity(formal[binder])
                    && edge.evidence.source.as_ref() == Some(&site.source)
            }));
        }
        if owner_name == "inner" {
            let mut calls = document.occurrences.iter().filter(|site| {
                site.source.span().start_byte() == start
                    && site.source.span().end_byte() == start + 4
                    && site.role == OccurrenceRole::CallSite
            });
            let call = calls
                .next()
                .expect("written call through a captured parameter");
            assert!(calls.next().is_none());
            assert_eq!(call.enclosing, Some(owner.id));
            assert!(matches!(call.target, OccurrenceTarget::Unresolved { .. }));
            assert!(!document.relations.iter().any(|edge| {
                edge.predicate == RelationPredicate::Calls
                    && edge.evidence.source.as_ref() == Some(&call.source)
            }));
        }
    }
}

#[test]
fn nested_python_functions_and_generic_class_methods_own_their_written_local_slots() {
    let source = "def outer(items):\n    amount = 99\n    changed = False\n    def inner(items):\n        nonlocal changed\n        changed = True\n        amount = 0\n        for entry in items:\n            amount += entry\n        return amount\n    return inner(items)\n\nclass Box[T]:\n    def count(self, source):\n        size: int = 0\n        for value in source:\n            size += value\n        return size\n";
    let output = output(source.as_bytes());
    let document = output.document();
    for (name, initial, augmented, returned, owner_name) in [
        (
            "amount",
            "amount = 0",
            "amount +=",
            "return amount",
            "inner",
        ),
        ("size", "size: int =", "size +=", "return size", "count"),
    ] {
        let binding = source.find(initial).unwrap() as u64;
        let update = source.find(augmented).unwrap() as u64;
        let use_site = (source.find(returned).unwrap() + "return ".len()) as u64;
        let width = name.len() as u64;
        let owner = document
            .entities
            .iter()
            .find(|entity| {
                entity.canonical_name == owner_name
                    && matches!(entity.kind, EntityKind::Function | EntityKind::Method)
            })
            .expect("written function owner");
        let slot = definition(document, name, binding, binding + width);
        assert!(document.entities.iter().any(|entity| {
            entity.id == slot
                && entity.container == Some(rootlight_ir::ContainerRef::Entity(owner.id))
        }));
        for (start, roles) in [
            (binding, &[OccurrenceRole::Write][..]),
            (
                update,
                &[
                    OccurrenceRole::Read,
                    OccurrenceRole::Reference,
                    OccurrenceRole::Write,
                ],
            ),
            (use_site, &[OccurrenceRole::Read, OccurrenceRole::Reference]),
        ] {
            for role in roles {
                let mut sites = document.occurrences.iter().filter(|site| {
                    site.source.span().start_byte() == start
                        && site.source.span().end_byte() == start + width
                        && site.role == *role
                });
                let site = sites
                    .next()
                    .unwrap_or_else(|| panic!("missing {role:?} of {name}"));
                assert!(sites.next().is_none());
                assert_eq!(site.target, OccurrenceTarget::Resolved { symbol: slot });
                assert_eq!(site.enclosing, Some(owner.id));
            }
        }
    }
}

#[test]
fn function_local_call_targets_remain_unavailable() {
    let result = output(
        b"def value():\n    pass\n\ndef owned(seed):\n    value = seed\n    return value()\n",
    );
    let document = result.document();
    assert_eq!(
        document
            .entities
            .iter()
            .filter(|entity| {
                entity.kind == EntityKind::Variable && entity.canonical_name == "value"
            })
            .count(),
        1
    );
    let calls: Vec<_> = document
        .occurrences
        .iter()
        .filter(|site| site.syntax_kind == "python.local_call_unavailable.call")
        .collect();
    assert_eq!(calls.len(), 1);
    assert!(matches!(
        calls[0].target,
        OccurrenceTarget::Unresolved { .. }
    ));
}

#[test]
fn function_local_reads_bind_only_to_their_exact_written_owner() {
    let source = "def first(seed):\n    value = seed + 1\n    return value * 2\n\ndef second(seed):\n    value = seed + 2\n    return value + 3\n\nprint(value)\n";
    let result = output(source.as_bytes());
    let document = result.document();
    for (name, start) in [
        ("first", source.find("return value").unwrap() + 7),
        ("second", source.rfind("return value").unwrap() + 7),
    ] {
        let owner = document
            .entities
            .iter()
            .find(|entity| entity.kind == EntityKind::Function && entity.canonical_name == name)
            .unwrap();
        let local = document
            .entities
            .iter()
            .find(|entity| {
                entity.kind == EntityKind::Variable
                    && entity.canonical_name == "value"
                    && entity.container == Some(rootlight_ir::ContainerRef::Entity(owner.id))
            })
            .unwrap();
        let start = u64::try_from(start).unwrap();
        let sites: Vec<_> = document
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Reference
                    && site.source.span().start_byte() == start
                    && site.source.span().end_byte() == start + 5
            })
            .collect();
        assert_eq!(sites.len(), 1);
        let site = sites[0];
        assert_eq!(site.syntax_kind, "python.local_read.reference");
        assert_eq!(site.enclosing, Some(owner.id));
        assert_eq!(site.source.content_hash(), content_hash(source.as_bytes()));
        assert_eq!(site.target, OccurrenceTarget::Resolved { symbol: local.id });
        let edges: Vec<_> = document
            .relations
            .iter()
            .filter(|edge| {
                edge.predicate == RelationPredicate::RefersTo
                    && edge.subject == RelationEndpoint::Occurrence(site.id)
                    && edge.object == RelationEndpoint::Entity(local.id)
            })
            .collect();
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0].evidence.source.as_ref(), Some(&site.source));
        assert_eq!(edges[0].provenance, site.provenance);
    }
    let outside = u64::try_from(source.rfind("value").unwrap()).unwrap();
    let site = document
        .occurrences
        .iter()
        .find(|site| {
            site.role == OccurrenceRole::Reference && site.source.span().start_byte() == outside
        })
        .unwrap();
    assert!(matches!(site.target, OccurrenceTarget::Unresolved { .. }));
}

#[test]
fn local_read_proof_separates_callee_reads_from_invocation_and_written_labels() {
    let source = "def owned(seed):\n    value = seed\n    value()\n    other.value\n    consume(value=value)\n    return value\n";
    let result = output(source.as_bytes());
    let document = result.document();
    let definition_start = u64::try_from(source.find("value =").unwrap()).unwrap();
    let target = definition(document, "value", definition_start, definition_start + 5);
    for start in [
        source.find("value()").unwrap(),
        source.find("value=value").unwrap() + 6,
        source.find("return value").unwrap() + 7,
    ] {
        let start = u64::try_from(start).unwrap();
        certified_reference(
            document,
            target,
            start,
            start + 5,
            "python.local_read.reference",
        );
    }
    let callee = source.find("value()").unwrap() as u64;
    let calls: Vec<_> = document
        .occurrences
        .iter()
        .filter(|site| {
            site.role == OccurrenceRole::CallSite
                && site.source.span().start_byte() == callee
                && site.source.span().end_byte() == callee + 5
        })
        .collect();
    let [call] = calls.as_slice() else {
        panic!("one invocation at the lexical callee");
    };
    assert!(matches!(call.target, OccurrenceTarget::Unresolved { .. }));
    for start in [
        source.find("other.value").unwrap() + 6,
        source.find("value=value").unwrap(),
    ] {
        let start = u64::try_from(start).unwrap();
        let sites: Vec<_> = document
            .occurrences
            .iter()
            .filter(|site| {
                matches!(
                    site.role,
                    OccurrenceRole::Reference | OccurrenceRole::CallSite
                ) && site.source.span().start_byte() == start
                    && site.source.span().end_byte() == start + 5
            })
            .collect();
        assert!(!sites.is_empty());
        for site in sites {
            assert!(matches!(site.target, OccurrenceTarget::Unresolved { .. }));
            assert!(!document.relations.iter().any(|edge| {
                edge.predicate == RelationPredicate::RefersTo
                    && edge.subject == RelationEndpoint::Occurrence(site.id)
            }));
        }
    }
}

#[test]
#[ignore = "requires the original Python corpus checkout"]
fn original_python_local_reads_keep_exact_targets_and_source() {
    let root = std::path::PathBuf::from(
        std::env::var_os("ROOTLIGHT_DIAGNOSTIC_CORPUS_ROOT").expect("original corpus root"),
    )
    .join("2_Python_Python");
    for (relative, witnesses) in [
        (
            "audio_filters/butterworth_filter.py",
            &[
                ("w0", 759, 761, 809, 811),
                ("w0", 759, 761, 829, 831),
                ("alpha", 838, 843, 930, 935),
                ("alpha", 838, 843, 970, 975),
            ][..],
        ),
        (
            "maths/area.py",
            &[
                ("semi_perimeter", 11807, 11821, 11879, 11893),
                ("semi_perimeter", 11807, 11821, 11906, 11920),
                ("semi_perimeter", 11807, 11821, 11942, 11956),
                ("area", 11857, 11861, 12021, 12025),
            ][..],
        ),
    ] {
        let raw = std::fs::read(root.join(relative)).unwrap();
        let result = output(&raw);
        let document = result.document();
        for &(name, declaration_start, declaration_end, start, end) in witnesses {
            assert_eq!(
                raw.get(usize::try_from(start).unwrap()..usize::try_from(end).unwrap()),
                Some(name.as_bytes())
            );
            let target = definition(document, name, declaration_start, declaration_end);
            certified_reference(document, target, start, end, "python.local_read.reference");
            let local = document
                .entities
                .iter()
                .find(|entity| entity.id == target)
                .unwrap();
            let rootlight_ir::ContainerRef::Entity(owner) = local.container.unwrap() else {
                panic!("the original local has a written function owner")
            };
            let site = document
                .occurrences
                .iter()
                .find(|site| {
                    site.role == OccurrenceRole::Reference
                        && site.source.span().start_byte() == start
                        && site.source.span().end_byte() == end
                })
                .unwrap();
            assert_eq!(site.enclosing, Some(owner));
            assert_eq!(site.source.content_hash(), content_hash(&raw));
        }
    }
}

#[test]
#[ignore = "requires the original Python corpus checkout"]
fn original_python_function_local_definitions_keep_physical_identity() {
    let root = std::path::PathBuf::from(
        std::env::var_os("ROOTLIGHT_DIAGNOSTIC_CORPUS_ROOT").expect("original corpus root"),
    )
    .join("2_Python_Python");
    for (path, expected, witnesses) in [
        (
            "audio_filters/butterworth_filter.py",
            85,
            vec![
                ("w0", 759, 761, "make_lowpass"),
                ("alpha", 838, 843, "make_lowpass"),
            ],
        ),
        (
            "maths/area.py",
            3,
            vec![
                ("semi_perimeter", 11807, 11821, "area_triangle_three_sides"),
                ("area", 11857, 11861, "area_triangle_three_sides"),
            ],
        ),
    ] {
        let bytes = std::fs::read(root.join(path)).expect("original source");
        let result = output(&bytes);
        let document = result.document();
        assert_eq!(
            document
                .entities
                .iter()
                .filter(|entity| entity.kind == EntityKind::Variable)
                .count(),
            expected,
            "{path}"
        );
        for (name, start, end, owner_name) in witnesses {
            let symbol = definition(document, name, start, end);
            assert!(document.entities.iter().any(|entity| entity.id == symbol
                && entity.kind == EntityKind::Variable
                && entity.canonical_name == name));
            let owner = document
                .entities
                .iter()
                .find(|entity| {
                    entity.kind == EntityKind::Function && entity.canonical_name == owner_name
                })
                .expect("original written function owner");
            assert_eq!(
                document
                    .relations
                    .iter()
                    .filter(|relation| {
                        relation.predicate == RelationPredicate::Contains
                            && relation.subject == RelationEndpoint::Entity(owner.id)
                            && relation.object == RelationEndpoint::Entity(symbol)
                    })
                    .count(),
                1
            );
        }
    }
}

#[test]
fn python_written_receiver_fields_keep_class_and_effect_owners() {
    let source = concat!(
        "class Bucket:\n",
        "    def __init__(owner, value, callback):\n",
        "        owner.level = value\n",
        "        owner.choose = callback\n",
        "    def total(bucket, advance):\n",
        "        bucket.level += advance\n",
        "        return bucket.level\n",
        "    def run(owner, item):\n",
        "        return owner.choose(item)\n",
        "    def snapshot(bucket, copies):\n",
        "        return [bucket.level for item in copies]\n",
        "    def override(bucket, copies):\n",
        "        return [bucket.level for bucket in copies]\n",
        "    def view(owner, other):\n",
        "        return other.level\n",
        "class Intercepted:\n",
        "    def __init__(self):\n",
        "        self.level = 5\n",
        "    def __setattr__(self, name, value):\n",
        "        object.__setattr__(self, name, value + 1)\n",
    );
    let analysis = output(source.as_bytes());
    let doc = analysis.document();
    let bucket = doc
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Class && entity.canonical_name == "Bucket")
        .unwrap()
        .id;
    let owner = |name| {
        doc.entities
            .iter()
            .find(|entity| {
                matches!(
                    entity.kind,
                    EntityKind::Function | EntityKind::Method | EntityKind::Constructor
                ) && entity.canonical_name == name
                    && entity.container == Some(rootlight_ir::ContainerRef::Entity(bucket))
            })
            .expect("written method owner")
            .id
    };
    let at = |start, width: usize, role| {
        doc.occurrences
            .iter()
            .filter(|site| {
                site.role == role
                    && site.source.span().start_byte() == start
                    && site.source.span().end_byte() == start + width as u64
            })
            .collect::<Vec<_>>()
    };
    for (name, written, prefix, uses) in [
        (
            "level",
            "owner.level =",
            "owner.",
            &[
                (
                    "owner.level =",
                    "owner.",
                    "__init__",
                    &[OccurrenceRole::Write][..],
                ),
                (
                    "bucket.level +=",
                    "bucket.",
                    "total",
                    &[
                        OccurrenceRole::Write,
                        OccurrenceRole::Read,
                        OccurrenceRole::Reference,
                    ][..],
                ),
                (
                    "return bucket.level",
                    "return bucket.",
                    "total",
                    &[OccurrenceRole::Read, OccurrenceRole::Reference][..],
                ),
            ][..],
        ),
        (
            "choose",
            "owner.choose =",
            "owner.",
            &[
                (
                    "owner.choose =",
                    "owner.",
                    "__init__",
                    &[OccurrenceRole::Write][..],
                ),
                (
                    "owner.choose(item)",
                    "owner.",
                    "run",
                    &[OccurrenceRole::Read, OccurrenceRole::Reference][..],
                ),
            ][..],
        ),
    ] {
        let start = (source.find(written).unwrap() + prefix.len()) as u64;
        let target = definition_of_kind(
            doc,
            name,
            start,
            start + name.len() as u64,
            EntityKind::Field,
        );
        assert!(doc.entities.iter().any(|entity| {
            entity.id == target
                && entity.kind == EntityKind::Field
                && entity.container == Some(rootlight_ir::ContainerRef::Entity(bucket))
        }));
        for &(marker, prefix, method, roles) in uses {
            let from = (source.find(marker).unwrap() + prefix.len()) as u64;
            for role in [
                OccurrenceRole::Reference,
                OccurrenceRole::Read,
                OccurrenceRole::Write,
            ] {
                let hits = at(from, name.len(), role);
                if roles.contains(&role) {
                    let [site] = hits.as_slice() else {
                        panic!("expected unique {role:?} at {marker}")
                    };
                    assert_eq!(site.target, OccurrenceTarget::Resolved { symbol: target });
                    assert_eq!(site.enclosing, Some(owner(method)));
                } else {
                    assert!(hits.is_empty(), "unexpected {role:?} at {marker}");
                }
            }
        }
    }
    let from = source.find("owner.choose(item)").unwrap() as u64;
    let calls = at(from, "owner.choose".len(), OccurrenceRole::CallSite);
    let [call] = calls.as_slice() else {
        panic!("expected exact field-value invocation")
    };
    assert!(matches!(call.target, OccurrenceTarget::Unresolved { .. }));
    assert_eq!(call.enclosing, Some(owner("run")));
    let unrelated = (source.find("other.level").unwrap() + "other.".len()) as u64;
    let foreign = at(unrelated, "level".len(), OccurrenceRole::Read);
    let [read] = foreign.as_slice() else {
        panic!("expected written unknown receiver Read")
    };
    assert!(matches!(read.target, OccurrenceTarget::Unresolved { .. }));
    let lexical_field = (source.find("owner.level =").unwrap() + "owner.".len()) as u64;
    let field = definition_of_kind(
        doc,
        "level",
        lexical_field,
        lexical_field + 5,
        EntityKind::Field,
    );
    for (expression, captures_receiver) in [
        ("[bucket.level for item in copies]", true),
        ("[bucket.level for bucket in copies]", false),
    ] {
        let start = source.find(expression).unwrap() as u64;
        let name = start + "[bucket.".len() as u64;
        let keyword = start + "[bucket.level ".len() as u64;
        let closure =
            definition_of_kind(doc, "<listcomp>", keyword, keyword + 3, EntityKind::Closure);
        let reads = at(name, 5, OccurrenceRole::Read);
        let [read] = reads.as_slice() else {
            panic!("expected written comprehension attribute read")
        };
        assert_eq!(read.enclosing, Some(closure));
        assert_eq!(
            read.target == (OccurrenceTarget::Resolved { symbol: field }),
            captures_receiver
        );
    }
    let intercepted = (source.find("self.level = 5").unwrap() + "self.".len()) as u64;
    assert!(at(intercepted, "level".len(), OccurrenceRole::Definition).is_empty());
}

#[test]
fn python_literal_slot_definitions_bind_the_written_receiver_effects() {
    let source = concat!(
        "class Warehouse:\n",
        "    class Bin:\n",
        "        __slots__ = \"weight\", \"label\"\n",
        "        def __init__(box, loaded):\n",
        "            box.weight = loaded\n",
        "        def add(container, extra):\n",
        "            container.weight += extra\n",
        "            return container.weight\n",
        "        def read_other(container, other):\n",
        "            return other.weight\n",
        "    def weight(self):\n",
        "        return 0\n",
        "class Flexible:\n",
        "    __slots__ = make_slots(\"weight\")\n",
        "    def read(self):\n",
        "        return self.weight\n",
    );
    let analysis = output(source.as_bytes());
    let document = analysis.document();
    let slot = (source.find("\"weight\",").unwrap() + 1) as u64;
    let field = definition_of_kind(document, "weight", slot, slot + 6, EntityKind::Field);
    let class = document
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Class && entity.canonical_name == "Bin")
        .expect("written nested class");
    let declared = document
        .entities
        .iter()
        .find(|entity| entity.id == field)
        .unwrap();
    assert_eq!(
        declared.container,
        Some(rootlight_ir::ContainerRef::Entity(class.id))
    );
    let at = |start, width, role| {
        document
            .occurrences
            .iter()
            .filter(|site| {
                site.role == role
                    && site.source.span().start_byte() == start
                    && site.source.span().end_byte() == start + width
            })
            .collect::<Vec<_>>()
    };
    assert!(at(slot, 6, OccurrenceRole::Write).is_empty());
    let unused = (source.find("\"label\"").unwrap() + 1) as u64;
    definition_of_kind(document, "label", unused, unused + 5, EntityKind::Field);
    for (marker, prefix, method, roles) in [
        (
            "box.weight =",
            "box.",
            "__init__",
            &[OccurrenceRole::Write][..],
        ),
        (
            "container.weight +=",
            "container.",
            "add",
            &[
                OccurrenceRole::Read,
                OccurrenceRole::Reference,
                OccurrenceRole::Write,
            ][..],
        ),
        (
            "return container.weight",
            "return container.",
            "add",
            &[OccurrenceRole::Read, OccurrenceRole::Reference][..],
        ),
    ] {
        let start = (source.find(marker).unwrap() + prefix.len()) as u64;
        let owner = document
            .entities
            .iter()
            .find(|entity| {
                entity.canonical_name == method
                    && entity.container == Some(rootlight_ir::ContainerRef::Entity(class.id))
            })
            .expect("written evaluation owner");
        for role in [
            OccurrenceRole::Read,
            OccurrenceRole::Reference,
            OccurrenceRole::Write,
        ] {
            let sites = at(start, 6, role);
            if roles.contains(&role) {
                let [site] = sites.as_slice() else {
                    panic!("expected one {role:?} at {marker}");
                };
                assert_eq!(site.target, OccurrenceTarget::Resolved { symbol: field });
                assert_eq!(site.enclosing, Some(owner.id));
            } else {
                assert!(sites.is_empty(), "unexpected {role:?} at {marker}");
            }
        }
    }
    let foreign = (source.find("other.weight").unwrap() + "other.".len()) as u64;
    let reads = at(foreign, 6, OccurrenceRole::Read);
    let [read] = reads.as_slice() else {
        panic!("expected foreign attribute load");
    };
    assert_ne!(read.target, OccurrenceTarget::Resolved { symbol: field });
    let computed = (source.find("make_slots(\"weight\")").unwrap() + "make_slots(\"".len()) as u64;
    assert!(at(computed, 6, OccurrenceRole::Definition).is_empty());
}

#[test]
fn python_written_receiver_field_artifact_keeps_its_effects_at_the_required_floor() {
    let implicit = "class Ledger:\n    def __init__(owner, carry):\n        owner.balance = carry\n    def update(book, addition):\n        book.balance += addition\n        return book.balance\n";
    check_receiver_field_artifact(
        implicit,
        implicit.find("owner.balance").unwrap() + "owner.".len(),
    );
}

#[test]
fn python_literal_slot_artifact_preserves_written_identity_at_the_required_floor() {
    let explicit = "class Ledger:\n    __slots__ = [\"balance\"]\n    def update(book, addition):\n        book.balance += addition\n        return book.balance\n";
    check_receiver_field_artifact(explicit, explicit.find("\"balance\"").unwrap() + 1);
}

fn check_receiver_field_artifact(text: &str, declaration_start: usize) {
    let source = text.as_bytes();
    let provider = Arc::new(provider());
    let case = case();
    let frontend = analyzer(&provider, case);
    let fixture = Fixture::new(case, source);
    let budget = limits();
    let initial = request(&fixture.snapshot, &fixture.source, case, &budget);
    let required = provider
        .required_syntax_fact_count(&initial.to_parse_request(), &deadline())
        .unwrap();
    let exact_budget = limits_with_syntax_records(required);
    let exact = request(&fixture.snapshot, &fixture.source, case, &exact_budget);
    let (observed, artifact) = frontend
        .analyze_and_capture(
            &exact,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    assert_eq!(
        artifact.required_syntax_fact_count(&deadline()).unwrap(),
        required
    );
    let document = observed.document();
    let initial = declaration_start as u64;
    let update = (text.find("book.balance +=").unwrap() + "book.".len()) as u64;
    let target = definition_of_kind(document, "balance", initial, initial + 7, EntityKind::Field);
    for role in [
        OccurrenceRole::Read,
        OccurrenceRole::Reference,
        OccurrenceRole::Write,
    ] {
        assert_eq!(
            document
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == role
                        && site.source.span().start_byte() == update
                        && site.source.span().end_byte() == update + 7
                        && site.target == (OccurrenceTarget::Resolved { symbol: target })
                })
                .count(),
            1,
            "artifact must preserve the authored {role:?}"
        );
    }
    let replay = frontend
        .analyze_from_artifact(
            &exact,
            &artifact,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    assert_eq!(replay.document(), document);
}

#[test]
fn python_doctest_written_bindings_remain_inside_their_transcript() {
    let source = concat!(
        "def transform():\n",
        "    return 'host'\n",
        "\n",
        "def demonstrate():\n",
        "    \"\"\"\n",
        "    >>> parked = 7  # doctest: +SKIP\n",
        "    >>> def transform():\n",
        "    ...     return 'example'\n",
        "    >>> result = transform()\n",
        "    >>>  # A separate comment-only prompt does not change the namespace.\n",
        "    >>> result\n",
        "    'example'\n",
        "    >>> [character for character in result]\n",
        "    ['e', 'x', 'a', 'm', 'p', 'l', 'e']\n",
        "    >>> replaced = 1\n",
        "    >>> replaced = 2\n",
        "    >>> replaced\n",
        "    2\n",
        "    \"\"\"\n",
        "\n",
        "def another():\n",
        "    \"\"\"\n",
        "    >>> transform()\n",
        "    'host'\n",
        "    \"\"\"\n",
    );
    let analysis = output(source.as_bytes());
    let document = analysis.document();
    assert!(
        !document
            .entities
            .iter()
            .any(|entity| entity.canonical_name == "parked")
    );
    let module_declaration = source.find("def transform").unwrap() + "def ".len();
    let example_declaration = source.find(">>> def transform").unwrap() + ">>> def ".len();
    let original = definition_of_kind(
        document,
        "transform",
        module_declaration as u64,
        (module_declaration + "transform".len()) as u64,
        EntityKind::Function,
    );
    let local = definition_of_kind(
        document,
        "transform",
        example_declaration as u64,
        (example_declaration + "transform".len()) as u64,
        EntityKind::Function,
    );
    let host = document
        .entities
        .iter()
        .find(|entity| {
            entity.kind == EntityKind::Function && entity.canonical_name == "demonstrate"
        })
        .unwrap();
    let namespace = document
        .entities
        .iter()
        .find(|entity| {
            entity.kind == EntityKind::Namespace
                && entity.container == Some(rootlight_ir::ContainerRef::Entity(host.id))
        })
        .expect("the documented examples share one nested namespace");
    let declaration = source.find(">>> result =").unwrap() + ">>> ".len();
    let variable = definition_of_kind(
        document,
        "result",
        declaration as u64,
        (declaration + "result".len()) as u64,
        EntityKind::Variable,
    );
    for symbol in [local, variable] {
        assert!(document.entities.iter().any(|entity| {
            entity.id == symbol
                && entity.container == Some(rootlight_ir::ContainerRef::Entity(namespace.id))
        }));
    }
    let at = |start, width, role| {
        document
            .occurrences
            .iter()
            .filter(|site| {
                site.role == role
                    && site.source.span().start_byte() == start as u64
                    && site.source.span().end_byte() == (start + width) as u64
            })
            .collect::<Vec<_>>()
    };
    let use_site = source.find(">>> result\n").unwrap() + ">>> ".len();
    let outer_iterable =
        source.find("for character in result").unwrap() + "for character in ".len();
    for (start, role) in [
        (declaration, OccurrenceRole::Write),
        (use_site, OccurrenceRole::Read),
        (use_site, OccurrenceRole::Reference),
        (outer_iterable, OccurrenceRole::Read),
        (outer_iterable, OccurrenceRole::Reference),
    ] {
        let rows = at(start, "result".len(), role);
        let [site] = rows.as_slice() else {
            panic!("expected one written doctest effect at {start}");
        };
        assert_eq!(site.enclosing, Some(namespace.id));
        assert_eq!(site.target, OccurrenceTarget::Resolved { symbol: variable });
    }
    let first = source.find(">>> replaced = 1").unwrap() + ">>> ".len();
    let second = source.find(">>> replaced = 2").unwrap() + ">>> ".len();
    let later = source.find(">>> replaced\n").unwrap() + ">>> ".len();
    let width = "replaced".len();
    let repeated = definition_of_kind(
        document,
        "replaced",
        first as u64,
        (first + width) as u64,
        EntityKind::Variable,
    );
    assert!(at(second, width, OccurrenceRole::Definition).is_empty());
    for (start, role) in [
        (first, OccurrenceRole::Write),
        (second, OccurrenceRole::Write),
        (later, OccurrenceRole::Read),
        (later, OccurrenceRole::Reference),
    ] {
        let rows = at(start, width, role);
        let [site] = rows.as_slice() else {
            panic!("expected one {role:?} for the reassigned variable at {start}");
        };
        assert_eq!(site.enclosing, Some(namespace.id));
        assert_eq!(site.target, OccurrenceTarget::Resolved { symbol: repeated });
    }
    let local_call = source.find(">>> result = transform").unwrap() + ">>> result = ".len();
    let independent_call = source.find(">>> transform()").unwrap() + ">>> ".len();
    for (start, target) in [(local_call, local), (independent_call, original)] {
        let rows = at(start, "transform".len(), OccurrenceRole::CallSite);
        let [site] = rows.as_slice() else {
            panic!("expected one written doctest call at {start}");
        };
        assert_eq!(site.target, OccurrenceTarget::Resolved { symbol: target });
    }
}

#[test]
fn python_doctest_reads_outer_bindings_from_comprehension_evaluation_scopes() {
    let direct = "[factor * item for item in range(factor)]";
    let nested = "[[item for item in range(factor)] for row in (1, 2)]";
    let shadowed = "[factor for factor in (1, 2)]";
    let text = format!(
        "def demonstrate():\n    \"\"\"\n    >>> factor = 2\n    >>> {direct}\n    >>> {nested}\n    >>> {shadowed}\n    \"\"\"\n"
    );
    let analysis = output(text.as_bytes());
    let document = analysis.document();
    let width = "factor".len() as u64;
    let declaration = (text.find(">>> factor =").unwrap() + ">>> ".len()) as u64;
    let binding = definition(document, "factor", declaration, declaration + width);
    for expression in [direct, nested] {
        let start = text.find(expression).unwrap() as u64;
        let until = start + expression.len() as u64;
        let position = start + expression.find("factor").unwrap() as u64;
        let owner = document
            .entities
            .iter()
            .find(|entity| {
                entity.kind == EntityKind::Closure
                    && entity.evidence.source.as_ref().is_some_and(|source| {
                        source.span().start_byte() == start && source.span().end_byte() == until
                    })
            })
            .expect("the expression's own evaluation scope is indexed");
        for role in [OccurrenceRole::Read, OccurrenceRole::Reference] {
            let sites: Vec<_> = document
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == role
                        && site.source.span().start_byte() == position
                        && site.source.span().end_byte() == position + width
                })
                .collect();
            let [site] = sites.as_slice() else {
                panic!("one {role:?} at {position}")
            };
            assert_eq!(site.enclosing, Some(owner.id));
            assert_eq!(site.target, OccurrenceTarget::Resolved { symbol: binding });
            let (subject, predicate) = if role == OccurrenceRole::Read {
                (RelationEndpoint::Entity(owner.id), RelationPredicate::Reads)
            } else {
                (
                    RelationEndpoint::Occurrence(site.id),
                    RelationPredicate::RefersTo,
                )
            };
            assert_eq!(
                document
                    .relations
                    .iter()
                    .filter(|edge| {
                        edge.subject == subject
                            && edge.predicate == predicate
                            && edge.object == RelationEndpoint::Entity(binding)
                            && edge.evidence.source.as_ref() == Some(&site.source)
                    })
                    .count(),
                1
            );
        }
    }
    let first_iterable = (text.find(direct).unwrap() + direct.rfind("factor").unwrap()) as u64;
    let transcript = document
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Namespace && entity.canonical_name == "<doctest>")
        .unwrap();
    for role in [OccurrenceRole::Read, OccurrenceRole::Reference] {
        let sites: Vec<_> = document
            .occurrences
            .iter()
            .filter(|site| {
                site.role == role
                    && site.source.span().start_byte() == first_iterable
                    && site.source.span().end_byte() == first_iterable + width
            })
            .collect();
        let [site] = sites.as_slice() else {
            panic!("one {role:?} in the first iterable")
        };
        assert_eq!(site.enclosing, Some(transcript.id));
        assert_eq!(site.target, OccurrenceTarget::Resolved { symbol: binding });
    }
    let negative = (text.find(shadowed).unwrap() + "[".len()) as u64;
    assert!(document.occurrences.iter().all(|site| {
        site.source.span().start_byte() != negative
            || site.target != (OccurrenceTarget::Resolved { symbol: binding })
    }));
}

#[test]
fn ordinary_python_calls_keep_their_evaluation_owners() {
    let text = concat!(
        "items = len([])\n",
        "if enabled:\n",
        "    print(len(items))\n",
        "def limit(count=float(\"inf\")):\n",
        "    return len([count])\n",
        "class Example:\n",
        "    label = str(1)\n",
        "    def convert(self, count=int(0)):\n",
        "        return int(count)\n",
    );
    let analyzed = output(text.as_bytes());
    let document = analyzed.document();
    for (spelling, source, kind, owner_name) in [
        ("len", "len([])", EntityKind::Module, None),
        ("print", "print(len(items))", EntityKind::Module, None),
        ("len", "len(items)", EntityKind::Module, None),
        ("float", "float(\"inf\")", EntityKind::Module, None),
        ("len", "len([count])", EntityKind::Function, Some("limit")),
        ("str", "str(1)", EntityKind::Class, Some("Example")),
        ("int", "int(0)", EntityKind::Class, Some("Example")),
        ("int", "int(count)", EntityKind::Method, Some("convert")),
    ] {
        let start = text.find(source).unwrap() as u64;
        let end = start + spelling.len() as u64;
        let sites: Vec<_> = document
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::CallSite
                    && (
                        site.source.span().start_byte(),
                        site.source.span().end_byte(),
                    ) == (start, end)
            })
            .collect();
        let [site] = sites.as_slice() else {
            panic!("one CallSite for {source}");
        };
        let owner = document
            .entities
            .iter()
            .find(|entity| Some(entity.id) == site.enclosing)
            .unwrap();
        assert_eq!(owner.kind, kind, "{source}");
        if let Some(name) = owner_name {
            assert_eq!(owner.canonical_name, name);
        }
        assert!(matches!(site.target, OccurrenceTarget::Unresolved { .. }));
        assert!(document.relations.iter().all(|edge| !matches!(
            edge.predicate,
            RelationPredicate::Calls | RelationPredicate::DispatchCandidate
        ) || edge.evidence.source.as_ref()
            != Some(&site.source)));
    }
}

#[test]
fn python_doctest_formal_reads_choose_the_function_slot() {
    let text = concat!(
        "def demonstrate():\n",
        "    \"\"\"\n",
        "    >>> factor = 20\n",
        "    >>> def scale(factor=factor, /, *, delta=2):\n",
        "    ...     return factor + delta\n",
        "    >>> scale(5, delta=3)\n",
        "    8\n",
        "    >>> factor\n",
        "    20\n",
        "    \"\"\"\n",
    );
    let analyzed = output(text.as_bytes());
    let document = analyzed.document();
    let offset = |source: &str| text.find(source).unwrap() as u64;
    let name = offset("scale(factor");
    let function = definition_of_kind(document, "scale", name, name + 5, EntityKind::Function);
    let function_entity = document
        .entities
        .iter()
        .find(|entity| entity.id == function)
        .unwrap();
    let extent = function_entity.evidence.source.as_ref().unwrap().span();
    assert_eq!(extent.start_byte(), offset("def scale("));
    assert_eq!(extent.end_byte(), offset("return factor + delta") + 21);
    let outside = offset("factor = 20");
    let transcript_slot = definition(document, "factor", outside, outside + 6);
    let body = offset("factor + delta");
    for (spelling, binder, usage) in [
        ("factor", offset("factor=factor"), body),
        ("delta", offset("delta=2"), body + 9),
    ] {
        let length = spelling.len() as u64;
        let parameter = definition_of_kind(
            document,
            spelling,
            binder,
            binder + length,
            EntityKind::Parameter,
        );
        assert_ne!(parameter, transcript_slot);
        assert!(document.entities.iter().any(|entity| entity.id == parameter
            && entity.kind == EntityKind::Parameter
            && entity.container == Some(rootlight_ir::ContainerRef::Entity(function))));
        for role in [OccurrenceRole::Reference, OccurrenceRole::Read] {
            let sites: Vec<_> = document
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == role
                        && site.source.span().start_byte() == usage
                        && site.source.span().end_byte() == usage + length
                })
                .collect();
            let [site] = sites.as_slice() else {
                panic!("one {role:?} at {usage}");
            };
            assert_eq!(site.enclosing, Some(function));
            assert_eq!(
                site.target,
                OccurrenceTarget::Resolved { symbol: parameter }
            );
            let (subject, predicate) = if role == OccurrenceRole::Read {
                (RelationEndpoint::Entity(function), RelationPredicate::Reads)
            } else {
                (
                    RelationEndpoint::Occurrence(site.id),
                    RelationPredicate::RefersTo,
                )
            };
            assert!(document.relations.iter().any(|edge| edge.subject == subject
                && edge.predicate == predicate
                && edge.object == RelationEndpoint::Entity(parameter)
                && edge.evidence.source.as_ref() == Some(&site.source)));
        }
    }
    let default = offset("factor=factor") + 7;
    assert!(document.occurrences.iter().all(|site| {
        site.source.span().start_byte() != default
            || !site
                .syntax_kind
                .starts_with("python.doctest_nested_formal_")
    }));
    let prompt = text.rfind("factor").unwrap() as u64;
    assert!(
        document
            .occurrences
            .iter()
            .any(|site| site.role == OccurrenceRole::Read
                && site.source.span().start_byte() == prompt
                && site.source.span().end_byte() == prompt + 6
                && site.target
                    == (OccurrenceTarget::Resolved {
                        symbol: transcript_slot
                    }))
    );
    let call = text.rfind("scale(").unwrap() as u64;
    assert!(
        document
            .occurrences
            .iter()
            .any(|site| site.role == OccurrenceRole::CallSite
                && site.source.span().start_byte() == call
                && site.source.span().end_byte() == call + 5
                && site.target == (OccurrenceTarget::Resolved { symbol: function }))
    );
}

#[test]
fn python_written_class_calls_target_only_their_unchanged_member() {
    let source = concat!(
        "class Unrelated:\n",
        "    def transform(value):\n",
        "        return value\n",
        "class Pipeline:\n",
        "    \"\"\"Owned conversion.\"\"\"\n",
        "    def transform(item):\n",
        "        return item + 1\n",
        "converted = Pipeline.transform(4)\n",
    );
    let result = output(source.as_bytes());
    let document = result.document();
    let start = source.find("transform(item)").unwrap() as u64;
    let method = definition_of_kind(document, "transform", start, start + 9, EntityKind::Method);
    let start = source.find("Pipeline.transform").unwrap() as u64;
    let end = start + "Pipeline.transform".len() as u64;
    let calls: Vec<_> = document
        .occurrences
        .iter()
        .filter(|site| {
            site.role == OccurrenceRole::CallSite
                && site.source.span().start_byte() == start
                && site.source.span().end_byte() == end
        })
        .collect();
    let [call] = calls.as_slice() else {
        panic!("one written class-method call");
    };
    assert_eq!(call.target, OccurrenceTarget::Resolved { symbol: method });
    assert!(
        document
            .entities
            .iter()
            .any(|entity| Some(entity.id) == call.enclosing && entity.kind == EntityKind::Module)
    );
    assert!(
        document
            .relations
            .iter()
            .any(|edge| edge.predicate == RelationPredicate::Calls
                && edge.subject == RelationEndpoint::Occurrence(call.id)
                && edge.object == RelationEndpoint::Entity(method)
                && edge.evidence.source.as_ref() == Some(&call.source))
    );

    for changed in [
        source.replace("converted = ", "alias = Pipeline\nconverted = "),
        source.replace("converted = ", "Pipeline.transform = int\nconverted = "),
        source.replace(
            "    def transform(item):",
            "    @staticmethod\n    def transform(item):",
        ),
        source.replace("class Pipeline:", "class Pipeline(Unrelated):"),
    ] {
        let result = output(changed.as_bytes());
        let start = changed.rfind("Pipeline.transform").unwrap() as u64;
        let sites: Vec<_> = result
            .document()
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::CallSite && site.source.span().start_byte() == start
            })
            .collect();
        let [site] = sites.as_slice() else {
            panic!("one written call under changed source");
        };
        assert!(matches!(site.target, OccurrenceTarget::Unresolved { .. }));
    }
}

#[test]
fn python_written_name_effects_use_their_evaluation_scope() {
    let text = concat!(
        "default_factory = bool\n",
        "class Pipeline:\n",
        "    factory = tuple\n",
        "    def execute(self, prepare=hex):\n",
        "        converted = str\n",
        "        return list\n",
        "if enabled:\n",
        "    alternative = int\n",
    );
    let analyzed = output(text.as_bytes());
    let document = analyzed.document();
    let module = document
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Module)
        .unwrap();
    let class = document
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Class && entity.canonical_name == "Pipeline")
        .unwrap();
    let method = document
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Method && entity.canonical_name == "execute")
        .unwrap();
    for (name, owner) in [
        ("bool", module),
        ("tuple", class),
        ("hex", class),
        ("str", method),
        ("list", method),
        ("int", module),
    ] {
        let start = text.find(name).unwrap() as u64;
        let end = start + name.len() as u64;
        for role in [OccurrenceRole::Read, OccurrenceRole::Reference] {
            let sites: Vec<_> = document
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == role
                        && site.source.span().start_byte() == start
                        && site.source.span().end_byte() == end
                })
                .collect();
            let [site] = sites.as_slice() else {
                panic!("one {role:?} for {name}");
            };
            assert_eq!(site.enclosing, Some(owner.id), "{role:?} for {name}");
            assert!(matches!(site.target, OccurrenceTarget::Unresolved { .. }));
            assert!(document.relations.iter().all(|edge| {
                !matches!(
                    edge.predicate,
                    RelationPredicate::Reads | RelationPredicate::RefersTo
                ) || edge.evidence.source.as_ref() != Some(&site.source)
            }));
        }
    }
}

#[test]
fn python_doctest_written_function_formals_survive_rebinding_and_decoration() {
    let text = concat!(
        "def demonstrate():\n",
        "    \"\"\"\n",
        "    >>> def convert(number):\n",
        "    ...     return number + 1\n",
        "    >>> convert(2)\n",
        "    3\n",
        "    >>> def convert(text):\n",
        "    ...     return text\n",
        "    >>> convert('abc')\n",
        "    'abc'\n",
        "    >>> @decorate\n",
        "    ... def render(item):\n",
        "    ...     return item\n",
        "    >>> render(4)\n",
        "    4\n",
        "    \"\"\"\n",
    );
    let analyzed = output(text.as_bytes());
    let document = analyzed.document();
    let offset = |source: &str| text.find(source).unwrap() as u64;
    let mut owners = Vec::new();
    for (name, formal, use_text) in [
        ("convert", "number", "return number"),
        ("convert", "text", "return text"),
        ("render", "item", "return item"),
    ] {
        let declaration = offset(&format!("{name}({formal}"));
        let name_end = declaration + name.len() as u64;
        let function =
            definition_of_kind(document, name, declaration, name_end, EntityKind::Function);
        assert!(!owners.contains(&function));
        owners.push(function);
        let length = formal.len() as u64;
        let binder = name_end + 1;
        let parameter = definition_of_kind(
            document,
            formal,
            binder,
            binder + length,
            EntityKind::Parameter,
        );
        assert!(document.entities.iter().any(|entity| entity.id == parameter
            && entity.container == Some(rootlight_ir::ContainerRef::Entity(function))));
        let use_start = offset(use_text) + "return ".len() as u64;
        for role in [OccurrenceRole::Reference, OccurrenceRole::Read] {
            let sites: Vec<_> = document
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == role
                        && site.source.span().start_byte() == use_start
                        && site.source.span().end_byte() == use_start + length
                })
                .collect();
            let [site] = sites.as_slice() else {
                panic!("one {role:?} for {formal}");
            };
            assert_eq!(site.enclosing, Some(function));
            assert_eq!(
                site.target,
                OccurrenceTarget::Resolved { symbol: parameter }
            );
            let (subject, predicate) = if role == OccurrenceRole::Read {
                (RelationEndpoint::Entity(function), RelationPredicate::Reads)
            } else {
                (
                    RelationEndpoint::Occurrence(site.id),
                    RelationPredicate::RefersTo,
                )
            };
            assert!(document.relations.iter().any(|edge| edge.subject == subject
                && edge.predicate == predicate
                && edge.object == RelationEndpoint::Entity(parameter)
                && edge.evidence.source.as_ref() == Some(&site.source)));
        }
    }
    for prompt in ["convert(2)", "convert('abc')", "render(4)"] {
        let start = offset(prompt);
        let calls: Vec<_> = document
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::CallSite && site.source.span().start_byte() == start
            })
            .collect();
        let [call] = calls.as_slice() else {
            panic!("one written call at {prompt}");
        };
        assert!(matches!(call.target, OccurrenceTarget::Unresolved { .. }));
    }
}

#[test]
fn python_doctest_artifact_preserves_written_bindings_at_the_required_floor() {
    let text = concat!(
        "def demonstrate():\n",
        "    \"\"\"\n",
        "    >>> value = 7\n",
        "    >>> value\n",
        "    7\n",
        "    >>> [value for unused in (0,)]\n",
        "    \"\"\"\n",
    );
    let provider = Arc::new(provider());
    let case = case();
    let frontend = analyzer(&provider, case);
    let fixture = Fixture::new(case, text.as_bytes());
    let budget = limits();
    let initial = request(&fixture.snapshot, &fixture.source, case, &budget);
    let required = provider
        .required_syntax_fact_count(&initial.to_parse_request(), &deadline())
        .unwrap();
    let exact_budget = limits_with_syntax_records(required);
    let exact = request(&fixture.snapshot, &fixture.source, case, &exact_budget);
    let (observed, artifact) = frontend
        .analyze_and_capture(
            &exact,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .expect("the measured syntax floor admits the authored doctest bindings");
    assert_eq!(
        artifact.required_syntax_fact_count(&deadline()).unwrap(),
        required
    );
    let document = observed.document();
    let scope = document
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Namespace)
        .expect("the written docstring namespace is mandatory");
    let start = (text.find(">>> value =").unwrap() + ">>> ".len()) as u64;
    let variable = definition(document, "value", start, start + 5);
    let read = (text.find(">>> value\n").unwrap() + ">>> ".len()) as u64;
    for (start, role) in [
        (start, OccurrenceRole::Write),
        (read, OccurrenceRole::Read),
        (read, OccurrenceRole::Reference),
    ] {
        assert_eq!(
            document
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == role
                        && site.source.span().start_byte() == start
                        && site.source.span().end_byte() == start + 5
                        && site.enclosing == Some(scope.id)
                        && site.target == (OccurrenceTarget::Resolved { symbol: variable })
                })
                .count(),
            1,
            "one written {role:?} at {start}"
        );
    }
    let nested = (text.find("[value").unwrap() + 1) as u64;
    let closure = document
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Closure)
        .unwrap();
    for role in [OccurrenceRole::Read, OccurrenceRole::Reference] {
        assert_eq!(
            document
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == role
                        && site.source.span().start_byte() == nested
                        && site.source.span().end_byte() == nested + 5
                        && site.enclosing == Some(closure.id)
                        && site.target == (OccurrenceTarget::Resolved { symbol: variable })
                })
                .count(),
            1
        );
    }
    let replay = frontend
        .analyze_from_artifact(
            &exact,
            &artifact,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    assert_eq!(replay.document(), document);
}

fn definition(
    document: &rootlight_ir::NormalizedIrDocument,
    name: &str,
    start: u64,
    end: u64,
) -> SymbolId {
    definition_of_kind(document, name, start, end, EntityKind::Variable)
}

fn definition_of_kind(
    document: &rootlight_ir::NormalizedIrDocument,
    name: &str,
    start: u64,
    end: u64,
    kind: EntityKind,
) -> SymbolId {
    let sites: Vec<_> = document
        .occurrences
        .iter()
        .filter(|site| {
            site.role == OccurrenceRole::Definition
                && site.source.span().start_byte() == start
                && site.source.span().end_byte() == end
        })
        .collect();
    assert_eq!(
        sites.len(),
        1,
        "one original Definition {name}@{start}..{end}"
    );
    let OccurrenceTarget::Resolved { symbol } = sites[0].target else {
        panic!("the initial declaration owns its Definition")
    };
    let entities: Vec<_> = document
        .entities
        .iter()
        .filter(|entity| entity.id == symbol)
        .collect();
    assert_eq!(entities.len(), 1);
    assert_eq!(entities[0].kind, kind);
    assert_eq!(entities[0].canonical_name, name);
    assert_eq!(entities[0].repository, sites[0].repository);
    assert_eq!(entities[0].generation, sites[0].generation);
    assert_eq!(entities[0].provenance, sites[0].provenance);
    assert_eq!(document.occurrences.iter().filter(|site| site.role == OccurrenceRole::Definition && matches!(site.target, OccurrenceTarget::Resolved { symbol: target } if target == symbol)).count(), 1, "updates never invent further Definitions");
    symbol
}

#[test]
fn original_module_total_has_one_initial_definition_after_augmented_write() {
    assert_eq!(ORIGINAL.len(), 1106);
    assert_eq!(&ORIGINAL[535..540], b"total");
    assert_eq!(&ORIGINAL[1010..1017], b"average");
    let output = output(ORIGINAL);
    definition(output.document(), "total", 535, 540);
    definition(output.document(), "average", 1010, 1017);
}

#[test]
fn original_module_total_reference_keeps_mandatory_target_contract() {
    assert_eq!(&ORIGINAL[1020..1025], b"total");
    let output = output(ORIGINAL);
    let document = output.document();
    let symbol = definition(document, "total", 535, 540);
    let references: Vec<_> = document
        .occurrences
        .iter()
        .filter(|site| {
            site.role == OccurrenceRole::Reference
                && site.source.span().start_byte() == 1020
                && site.source.span().end_byte() == 1025
        })
        .collect();
    assert_eq!(references.len(), 1);
    assert!(
        matches!(references[0].target, OccurrenceTarget::Resolved { symbol: target } if target == symbol),
        "the exact original use must bind to its written module slot"
    );
    let edges: Vec<_> = document
        .relations
        .iter()
        .filter(|edge| {
            edge.predicate == RelationPredicate::RefersTo
                && edge.subject == RelationEndpoint::Occurrence(references[0].id)
                && edge.object == RelationEndpoint::Entity(symbol)
        })
        .collect();
    assert_eq!(edges.len(), 1);
    assert_eq!(
        edges[0].evidence.source.as_ref(),
        Some(&references[0].source)
    );
    assert_eq!(edges[0].provenance, references[0].provenance);
}

#[test]
fn renamed_updates_keep_one_written_identity_across_generations() {
    let provider = Arc::new(provider());
    let case = case();
    let fixture = Fixture::new(
        case,
        b"amount = 7\nfor entry in []:\n    amount += entry\namount *= 3\n",
    );
    let budget = limits();
    let first = analyze(
        &analyzer(&provider, case),
        &request(&fixture.snapshot, &fixture.source, case, &budget),
        &ExtensionSupport::default(),
    );
    let original = definition(first.document(), "amount", 0, 6);
    let changed =
        fixture.rewrite(b"amount = 987\nfor entry in []:\n    amount += entry\namount *= 5\n");
    let next = analyze(
        &analyzer(&provider, case),
        &request(&changed.snapshot, &changed.source, case, &budget),
        &ExtensionSupport::default(),
    );
    assert_eq!(original, definition(next.document(), "amount", 0, 6));
    assert_ne!(
        first.document().files[0].generation,
        next.document().files[0].generation
    );
    assert_ne!(
        first.document().files[0].content_hash,
        next.document().files[0].content_hash
    );
}

#[test]
fn ordinary_rebinding_shadow_and_dynamic_namespaces_still_refuse_binding() {
    for source in [
        "value = 1\nvalue += 2\nvalue = 3\n",
        "value += 2\nvalue = 1\n",
        "value = 1\nfor value in []:\n    value += 2\n",
        "value = 1\nimport other as value\nvalue += 2\n",
        "value = 1\nif (value := 2):\n    value += 3\n",
        "value = 1\ndel value\nvalue += 2\n",
        "value = 1\nglobals()['value'] = 2\nvalue += 3\n",
    ] {
        let output = output(source.as_bytes());
        assert!(
            !output
                .document()
                .entities
                .iter()
                .any(|entity| entity.kind == EntityKind::Variable
                    && entity.canonical_name == "value"),
            "{source}"
        );
    }
    for source in [
        "value = 1\ndef owned():\n    value += 2\n",
        "value = 1\nclass Owned:\n    value += 2\n",
    ] {
        let output = output(source.as_bytes());
        let document = output.document();
        let global = definition(document, "value", 0, 5);
        let nested = source.find("value +=").unwrap() as u64;
        let mut writes = document.occurrences.iter().filter(|site| {
            site.source.span().start_byte() == nested
                && site.source.span().end_byte() == nested + 5
                && site.role == OccurrenceRole::Write
        });
        let write = writes.next().expect("authored nested augmented write");
        assert!(writes.next().is_none());
        assert_ne!(write.target, OccurrenceTarget::Resolved { symbol: global });
    }
}

#[test]
fn unproved_augmented_calls_stay_unresolved_and_lambda_has_its_written_parameter() {
    let source = b"value = 1\nvalue += 2\nvalue()\nshadow = lambda value: value\n";
    let output = output(source);
    let document = output.document();
    definition(document, "value", 0, 5);
    let call = source
        .windows(7)
        .position(|bytes| bytes == b"value()")
        .unwrap();
    for role in [OccurrenceRole::Reference, OccurrenceRole::CallSite] {
        let sites: Vec<_> = document
            .occurrences
            .iter()
            .filter(|site| {
                site.role == role
                    && site.source.span().start_byte() == u64::try_from(call).unwrap()
                    && site.source.span().end_byte() == u64::try_from(call + 5).unwrap()
            })
            .collect();
        assert!(!sites.is_empty());
        assert!(
            sites
                .iter()
                .all(|site| matches!(site.target, OccurrenceTarget::Unresolved { .. }))
        );
    }
    assert_written_lambda_parameter(document, std::str::from_utf8(source).unwrap());
}

fn assert_written_lambda_parameter(document: &rootlight_ir::NormalizedIrDocument, source: &str) {
    let parameter = source.find("lambda value").unwrap() + "lambda ".len();
    let read = source.rfind("value").unwrap();
    let at = |start: usize, role| {
        document
            .occurrences
            .iter()
            .filter(move |site| {
                site.role == role
                    && site.source.span().start_byte() == start as u64
                    && site.source.span().end_byte() == (start + "value".len()) as u64
            })
            .collect::<Vec<_>>()
    };
    let definitions = at(parameter, OccurrenceRole::Definition);
    let sites = at(read, OccurrenceRole::Reference);
    let [definition] = definitions.as_slice() else {
        panic!("missing written lambda parameter")
    };
    let [site] = sites.as_slice() else {
        panic!("missing written lambda use")
    };
    let OccurrenceTarget::Resolved { symbol } = definition.target else {
        panic!("written lambda definition must have a symbol");
    };
    assert_eq!(site.target, definition.target);
    let binder = document
        .entities
        .iter()
        .find(|entity| entity.id == symbol)
        .unwrap();
    assert_eq!(binder.kind, EntityKind::Parameter);
    assert_eq!(
        binder.container,
        site.enclosing.map(rootlight_ir::ContainerRef::Entity)
    );
}

#[test]
fn augmented_identity_projects_through_bom_and_utf16_without_update_definitions() {
    let text = format!("# λ 😀\n{}", std::str::from_utf8(ORIGINAL).unwrap());
    let logical = text.find("total = 0").unwrap();
    for encoding in ["utf-8", "utf-16le", "utf-16be"] {
        let mut raw = match encoding {
            "utf-8" => vec![0xef, 0xbb, 0xbf],
            "utf-16le" => vec![0xff, 0xfe],
            _ => vec![0xfe, 0xff],
        };
        if encoding == "utf-8" {
            raw.extend_from_slice(text.as_bytes());
        } else {
            for unit in text.encode_utf16() {
                raw.extend_from_slice(&if encoding == "utf-16le" {
                    unit.to_le_bytes()
                } else {
                    unit.to_be_bytes()
                });
            }
        }
        let (start, end) = if encoding == "utf-8" {
            (3 + logical, 3 + logical + 5)
        } else {
            let start = 2 + 2 * text[..logical].encode_utf16().count();
            (start, start + 10)
        };
        let case = case();
        let fixture = Fixture::new(case, &raw);
        let provider = Arc::new(provider());
        let budget = limits();
        let request = AnalysisRequest::new_with_parse_context(
            GenerationBoundSnapshot::new(&fixture.snapshot, &fixture.source).unwrap(),
            language(case),
            EncodingId::new(encoding).unwrap(),
            Vec::new(),
            AnalysisTier::TierD,
            build_context(),
            &budget,
        )
        .unwrap()
        .with_generated_status(false);
        let output = analyze(
            &analyzer(&provider, case),
            &request,
            &ExtensionSupport::default(),
        );
        validate_ir_document(output.document(), budget.ir(), &ExtensionSupport::default()).unwrap();
        let symbol = definition(
            output.document(),
            "total",
            u64::try_from(start).unwrap(),
            u64::try_from(end).unwrap(),
        );
        let logical_read = text.rfind("total").unwrap();
        let (read_start, read_end) = if encoding == "utf-8" {
            (3 + logical_read, 3 + logical_read + 5)
        } else {
            let start = 2 + 2 * text[..logical_read].encode_utf16().count();
            (start, start + 10)
        };
        reference(
            output.document(),
            symbol,
            u64::try_from(read_start).unwrap(),
            u64::try_from(read_end).unwrap(),
        );
        assert_eq!(output.document().files[0].content_hash, content_hash(&raw));
        assert_eq!(
            output.document().files[0].byte_length,
            u64::try_from(raw.len()).unwrap()
        );
    }
}

#[test]
fn augmented_write_keeps_explicit_runtime_gaps() {
    let output = output(b"value = 1\nvalue += 2\n");
    definition(output.document(), "value", 0, 5);
    for domain in [
        FactDomain::Entities,
        FactDomain::Occurrences,
        FactDomain::Relations,
    ] {
        assert!(output.document().skipped_regions.iter().any(|gap| gap.domain == domain && gap.detail == "python-augmented-write-value-effects-execution-and-read-target-binding-unavailable"));
    }
}

fn reference(
    document: &rootlight_ir::NormalizedIrDocument,
    target: SymbolId,
    start: u64,
    end: u64,
) {
    certified_reference(document, target, start, end, "python.module_read.reference");
}

fn certified_reference(
    document: &rootlight_ir::NormalizedIrDocument,
    target: SymbolId,
    start: u64,
    end: u64,
    syntax: &str,
) {
    let sites: Vec<_> = document
        .occurrences
        .iter()
        .filter(|site| {
            site.role == OccurrenceRole::Reference
                && site.source.span().start_byte() == start
                && site.source.span().end_byte() == end
        })
        .collect();
    assert_eq!(sites.len(), 1);
    let site = sites[0];
    assert_eq!(site.syntax_kind, syntax);
    assert!(matches!(site.target, OccurrenceTarget::Resolved { symbol } if symbol == target));
    let edges: Vec<_> = document
        .relations
        .iter()
        .filter(|edge| {
            edge.predicate == RelationPredicate::RefersTo
                && edge.subject == RelationEndpoint::Occurrence(site.id)
                && edge.object == RelationEndpoint::Entity(target)
        })
        .collect();
    assert_eq!(edges.len(), 1);
    assert_eq!(edges[0].repository, site.repository);
    assert_eq!(edges[0].generation, site.generation);
    assert_eq!(edges[0].provenance, site.provenance);
    assert_eq!(edges[0].evidence.source.as_ref(), Some(&site.source));
    assert_eq!(
        rootlight_ir::derive_relation_record_id(edges[0]).unwrap(),
        edges[0].id
    );
}

#[test]
fn renamed_module_slots_resolve_flat_operands_without_calls_or_runtime_value_claims() {
    for source in [
        "amount = 3\nfor entry in []:\n    amount += entry\ncopy = (amount + 1) / 2\n",
        "amount = 3\namount *= 2\ncopy = amount",
    ] {
        let output = output(source.as_bytes());
        let document = output.document();
        let target = definition(document, "amount", 0, 6);
        let start = source.rfind("amount").unwrap();
        reference(
            document,
            target,
            u64::try_from(start).unwrap(),
            u64::try_from(start + 6).unwrap(),
        );
        assert!(
            !document
                .relations
                .iter()
                .any(|edge| edge.predicate == RelationPredicate::Calls)
        );
        let reads: Vec<_> = document
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Read
                    && site.source.span().start_byte() == start as u64
                    && site.source.span().end_byte() == (start + 6) as u64
            })
            .collect();
        let [read] = reads.as_slice() else {
            panic!("expected the exact typed operand")
        };
        assert!(
            matches!(read.target, OccurrenceTarget::Unresolved { .. })
                || read.target == OccurrenceTarget::Resolved { symbol: target }
        );
    }
}

#[test]
fn module_name_spelling_does_not_qualify_member_call_subscript_or_conditional_uses() {
    for suffix in [
        "copy = holder.value\n",
        "copy = value()\n",
        "copy = value[0]\n",
        "copy = value if ready else 0\n",
    ] {
        let source = format!("value = 1\nvalue += 2\n{suffix}");
        let output = output(source.as_bytes());
        definition(output.document(), "value", 0, 5);
        let start = source.rfind("value").unwrap();
        let sites: Vec<_> = output
            .document()
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Reference
                    && site.source.span().start_byte() == u64::try_from(start).unwrap()
                    && site.source.span().end_byte() == u64::try_from(start + 5).unwrap()
            })
            .collect();
        assert!(!sites.is_empty(), "{source}");
        assert!(
            sites
                .iter()
                .all(|site| !matches!(site.target, OccurrenceTarget::Resolved { .. })),
            "{source}"
        );
    }
}

#[test]
fn full_original_required_count_matches_artifact_rebind_and_exact_one_less_refusal() {
    let provider = Arc::new(provider());
    let case = case();
    let frontend = analyzer(&provider, case);
    let fixture = Fixture::new(case, ORIGINAL);
    let budget = limits();
    let initial = request(&fixture.snapshot, &fixture.source, case, &budget);
    let required = provider
        .required_syntax_fact_count(&initial.to_parse_request(), &deadline())
        .unwrap();
    assert!(required > 0);
    let exact_budget = limits_with_syntax_records(required);
    let exact = request(&fixture.snapshot, &fixture.source, case, &exact_budget);
    let (output, artifact) = frontend
        .analyze_and_capture(
            &exact,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    assert_eq!(
        artifact.required_syntax_fact_count(&deadline()).unwrap(),
        required
    );
    let target = definition(output.document(), "total", 535, 540);
    reference(output.document(), target, 1020, 1025);
    let replay = frontend
        .analyze_from_artifact(
            &exact,
            &artifact,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    assert_eq!(replay.document(), output.document());
    let next = fixture.next_generation();
    let next_request = request(&next.snapshot, &next.source, case, &exact_budget);
    let rebound = frontend
        .analyze_from_artifact(
            &next_request,
            &artifact,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    let target = definition(rebound.document(), "total", 535, 540);
    reference(rebound.document(), target, 1020, 1025);
    assert_eq!(
        rebound.document(),
        analyze(&frontend, &next_request, &ExtensionSupport::default()).document()
    );
    let small_budget = limits_with_syntax_records(required - 1);
    let small = request(&fixture.snapshot, &fixture.source, case, &small_budget);
    assert_eq!(
        provider
            .required_syntax_fact_count(&small.to_parse_request(), &deadline())
            .unwrap(),
        required
    );
    for error in [
        frontend.prepare_artifact(&small, &deadline()).unwrap_err(),
        rootlight_adapter_sdk::execute_parse(
            provider.as_ref(),
            &small.to_parse_request(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap_err(),
    ] {
        assert!(
            matches!(error, AdapterError::Sink(SinkError::StreamLimit { resource: ResourceKind::RequiredSyntaxFacts, observed, limit }) if observed == required && limit == required - 1),
            "{error:?}"
        );
    }
}

#[test]
fn observe_complete_original_required_admission_and_rebound_reference_dispositions() {
    let provider = Arc::new(provider());
    let case = case();
    let fixture = Fixture::new(case, ORIGINAL);
    let ordinary = limits();
    let initial = request(&fixture.snapshot, &fixture.source, case, &ordinary);
    let required = provider
        .required_syntax_fact_count(&initial.to_parse_request(), &deadline())
        .unwrap();
    let exact_budget = limits_with_syntax_records(required);
    let exact = request(&fixture.snapshot, &fixture.source, case, &exact_budget);
    let parsed = rootlight_adapter_sdk::execute_parse(
        provider.as_ref(),
        &exact.to_parse_request(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .unwrap();
    eprintln!(
        "required={required} coverage={:?} diagnostics={:?}",
        parsed.report().coverage(),
        parsed.diagnostics()
    );
    for fact in parsed
        .facts()
        .iter()
        .filter(|fact| fact.syntax_kind().as_str().contains("module_"))
    {
        eprintln!(
            "required-frame id={} parent={:?} kind={:?} label={} span={}..{}",
            fact.local_id(),
            fact.parent(),
            fact.kind(),
            fact.syntax_kind().as_str(),
            fact.span().start_byte(),
            fact.span().end_byte()
        );
    }
    let frontend = analyzer(&provider, case);
    let (output, artifact) = frontend
        .analyze_and_capture(
            &exact,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    definition(output.document(), "total", 535, 540);
    eprintln!(
        "initial exact Reference={:?}",
        output
            .document()
            .occurrences
            .iter()
            .filter(|site| site.role == OccurrenceRole::Reference
                && site.source.span().start_byte() == 1020)
            .collect::<Vec<_>>()
    );
    let next = fixture.next_generation();
    let next_request = request(&next.snapshot, &next.source, case, &exact_budget);
    let rebound = frontend
        .analyze_from_artifact(
            &next_request,
            &artifact,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    definition(rebound.document(), "total", 535, 540);
    eprintln!(
        "rebound exact Reference={:?}",
        rebound
            .document()
            .occurrences
            .iter()
            .filter(|site| site.role == OccurrenceRole::Reference
                && site.source.span().start_byte() == 1020)
            .collect::<Vec<_>>()
    );
}

#[test]
fn comprehension_local_targets_preserve_the_outer_binding_and_own_their_uses() {
    for expression in [
        "[value for value in []]",
        "{value for value in []}",
        "{value: item for value, item in []}",
        "(value for value in [])",
        "[value for value in [] for item in []]",
        "[(value, other) for (value, other) in []]",
    ] {
        let source = format!("value = 1\nvalue += 2\ncopy = {expression}\nresult = value + 1\n");
        let result = output(source.as_bytes());
        let target = definition(result.document(), "value", 0, 5);
        let start = u64::try_from(source.rfind("value").unwrap()).unwrap();
        reference(result.document(), target, start, start + 5);
        let begin = source.find("copy =").unwrap();
        let end = begin + source[begin..].find('\n').unwrap();
        let body = source[begin..end].find("value").unwrap() + begin;
        let binder =
            source[body + "value".len()..end].find("value").unwrap() + body + "value".len();
        let iteration_variable = definition(
            result.document(),
            "value",
            binder as u64,
            (binder + "value".len()) as u64,
        );
        assert_ne!(iteration_variable, target);
        certified_reference(
            result.document(),
            iteration_variable,
            body as u64,
            (body + "value".len()) as u64,
            "python.comprehension_read.reference",
        );
        let sites: Vec<_> = result
            .document()
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Reference
                    && site.source.span().start_byte() >= u64::try_from(begin).unwrap()
                    && site.source.span().end_byte() <= u64::try_from(end).unwrap()
            })
            .collect();
        assert!(!sites.is_empty(), "{source}");
        assert!(
            sites
                .iter()
                .all(|site| site.target != OccurrenceTarget::Resolved { symbol: target }),
            "{source}"
        );
    }
}

#[test]
fn comprehension_walrus_and_module_loop_writes_keep_explicit_rebinding_limits() {
    for suffix in [
        "for value in []:\n    pass\n",
        "copy = [(value := item) for item in []]\n",
        "copy = [[(value := item) for item in []] for unused in []]\n",
    ] {
        let source = format!("value = 1\nvalue += 2\n{suffix}result = value + 1\n");
        let result = output(source.as_bytes());
        assert!(
            !result.document().occurrences.iter().any(|site| {
                site.role == OccurrenceRole::Definition
                    && site.source.span().start_byte() == 0
                    && site.source.span().end_byte() == 5
            }),
            "{source}"
        );
        let start = u64::try_from(source.rfind("value").unwrap()).unwrap();
        let sites: Vec<_> = result
            .document()
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Reference && site.source.span().start_byte() == start
            })
            .collect();
        assert!(!sites.is_empty(), "{source}");
        assert!(
            sites
                .iter()
                .all(|site| !matches!(site.target, OccurrenceTarget::Resolved { .. })),
            "{source}"
        );
    }
}

// Append to the existing Python module-update public regressions.
// Coverage admission cannot substitute for the exact native/source witness joins.

fn assert_original_module_read_unresolved(document: &rootlight_ir::NormalizedIrDocument) {
    definition(document, "total", 535, 540);
    let sites: Vec<_> = document
        .occurrences
        .iter()
        .filter(|site| {
            site.role == OccurrenceRole::Reference
                && site.source.span().start_byte() == 1020
                && site.source.span().end_byte() == 1025
        })
        .collect();
    assert_eq!(sites.len(), 1);
    assert_eq!(sites[0].syntax_kind, "python.module_read.reference");
    assert!(matches!(
        sites[0].target,
        OccurrenceTarget::Unresolved { .. }
    ));
    assert!(!document.relations.iter().any(|edge| {
        edge.predicate == RelationPredicate::RefersTo
            && edge.subject == RelationEndpoint::Occurrence(sites[0].id)
    }));
}

#[test]
fn original_module_read_coverage_and_required_witnesses_are_independent() {
    use rootlight_adapter_sdk::{
        CoverageReport, SyntaxFact, SyntaxFactKind, testkit::MockParseProvider,
    };

    let native = provider();
    let case = case();
    let fixture = Fixture::new(case, ORIGINAL);
    let budget = limits();
    let initial = request(&fixture.snapshot, &fixture.source, case, &budget);
    let parsed = rootlight_adapter_sdk::execute_parse(
        &native,
        &initial.to_parse_request(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .unwrap();
    let original = parsed.facts();
    let root = original
        .iter()
        .find(|fact| fact.kind() == SyntaxFactKind::Root)
        .unwrap();
    for label in [
        "python.module_binding_context.signature",
        "python.module_target.signature",
        "python.module_read.reference",
    ] {
        assert_eq!(
            original
                .iter()
                .filter(|fact| fact.syntax_kind().as_str() == label)
                .count(),
            1,
            "the real native baseline supplies {label}"
        );
    }

    for status in [
        CoverageStatus::Complete,
        CoverageStatus::Bounded,
        CoverageStatus::Sampled,
        CoverageStatus::Unknown,
    ] {
        let coverage = CoverageReport::new(
            AnalysisTier::TierD,
            status,
            ORIGINAL.len(),
            ORIGINAL.len(),
            usize::from(status != CoverageStatus::Complete),
            Vec::new(),
        )
        .unwrap();
        let mock = MockParseProvider::new(
            native.capabilities().clone(),
            original.to_vec(),
            parsed.diagnostics().to_vec(),
            coverage,
        );
        let frontend = TreeSitterAnalyzer::new(
            Arc::new(mock),
            producer_identity(),
            language(case),
            case.frontend,
            content_hash(BINARY_SEED),
        )
        .unwrap();
        let (output, artifact) = frontend
            .analyze_and_capture(
                &initial,
                ExtensionSupport::default(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline(),
            )
            .unwrap();
        let next = fixture.next_generation();
        let next_request = request(&next.snapshot, &next.source, case, &budget);
        let rebound = frontend
            .analyze_from_artifact(
                &next_request,
                &artifact,
                ExtensionSupport::default(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline(),
            )
            .unwrap();
        for document in [output.document(), rebound.document()] {
            validate_ir_document(document, budget.ir(), &ExtensionSupport::default()).unwrap();
            assert_eq!(document.files[0].content_hash, content_hash(ORIGINAL));
            assert_eq!(document.files[0].byte_length, 1106);
            if matches!(status, CoverageStatus::Complete | CoverageStatus::Bounded) {
                let target = definition(document, "total", 535, 540);
                reference(document, target, 1020, 1025);
            } else {
                assert_original_module_read_unresolved(document);
            }
        }
        assert_eq!(
            output.document().files[0].generation,
            fixture.source.generation()
        );
        assert_eq!(
            rebound.document().files[0].generation,
            next.source.generation()
        );
        assert_ne!(
            output.document().files[0].generation,
            rebound.document().files[0].generation
        );
    }

    for label in [
        "python.module_binding_context.signature",
        "python.module_target.signature",
    ] {
        for mutation in ["missing", "duplicate", "reparented"] {
            let mut facts = original.to_vec();
            let index = facts
                .iter()
                .position(|fact| fact.syntax_kind().as_str() == label)
                .unwrap();
            let fact = facts[index].clone();
            match mutation {
                "missing" => {
                    facts.remove(index);
                }
                "duplicate" => {
                    let id = facts.iter().map(SyntaxFact::local_id).max().unwrap() + 1;
                    facts.push(SyntaxFact::new(
                        id,
                        fact.parent(),
                        fact.kind(),
                        fact.span(),
                        fact.depth(),
                        fact.syntax_kind().clone(),
                    ));
                }
                "reparented" => {
                    facts[index] = SyntaxFact::new(
                        fact.local_id(),
                        Some(root.local_id()),
                        fact.kind(),
                        fact.span(),
                        root.depth() + 1,
                        fact.syntax_kind().clone(),
                    );
                }
                _ => unreachable!(),
            }
            let coverage = CoverageReport::new(
                AnalysisTier::TierD,
                CoverageStatus::Bounded,
                ORIGINAL.len(),
                ORIGINAL.len(),
                1,
                Vec::new(),
            )
            .unwrap();
            let mock = MockParseProvider::new(
                native.capabilities().clone(),
                facts,
                parsed.diagnostics().to_vec(),
                coverage,
            );
            let frontend = TreeSitterAnalyzer::new(
                Arc::new(mock),
                producer_identity(),
                language(case),
                case.frontend,
                content_hash(BINARY_SEED),
            )
            .unwrap();
            match rootlight_adapter_sdk::execute_analysis(
                &frontend,
                &initial,
                ExtensionSupport::default(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline(),
            ) {
                Ok(output) => {
                    assert_original_module_read_unresolved(output.document());
                    validate_ir_document(
                        output.document(),
                        budget.ir(),
                        &ExtensionSupport::default(),
                    )
                    .unwrap();
                }
                Err(AdapterError::ProviderFailed { code })
                    if mutation == "reparented"
                        && code.as_str() == "treesitter-lowering-parent" => {}
                Err(error) => panic!("{label}/{mutation}: unexpected refusal {error:?}"),
            }
        }
    }
}
