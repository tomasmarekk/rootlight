//! Exercises exact returned-object calls through the durable TypeScript project path.

use super::*;

const CLIENT: &str = concat!(
    "import { create as factory } from './provider';\n",
    "export function run() {\n",
    "  const { 'written': renamed, arrow, fallback = () => -1 } = factory();\n",
    "  renamed(); arrow(); fallback();\n",
    "}\n",
);
const IMPLEMENTATION: &str = "async function selected() { return 1; }";
const PROVIDER: &str = concat!(
    "export function create() {\n",
    "  async function selected() { return 1; }\n",
    "  function normalize(selected: () => void) { selected(); }\n",
    "  return { written: selected, arrow: () => 2 };\n",
    "}\n",
);

#[test]
fn typescript_const_destructuring_dispatch_follows_written_return_values_and_edits() {
    let source = durable_test_tempdir();
    let storage = durable_test_tempdir();
    write_language_fixture(
        source.path(),
        &[("client.ts", CLIENT), ("provider.ts", PROVIDER)],
    );
    let paths = rootlight_runtime::RuntimePaths::new(
        storage.path().join("state"),
        storage.path().join("runtime"),
    )
    .unwrap();
    paths.prepare_owner().unwrap();
    let mut service = FirstSliceService::new_durable_with_project_analyzer(
        2,
        paths.state_dir(),
        Arc::new(SourceBackedModuleNamesProject),
        &deadline(),
    )
    .unwrap();
    let provider = source.path().join("provider.ts");
    let observe = |service: &mut FirstSliceService,
                   implementation: &str,
                   exact_named: bool,
                   exact_arrow: bool| {
        let receipt = service
            .index_repository_with_mode(source.path(), FirstSliceIndexMode::Deep, &deadline())
            .unwrap();
        let snapshot = service
            .loaded_generation_snapshot(receipt.generation)
            .unwrap();
        let document = snapshot.document();
        let by_path = |path| {
            document
                .files
                .iter()
                .find(|file| file.path == path)
                .unwrap()
                .id
        };
        let client = by_path("client.ts");
        let provider_file = by_path("provider.ts");
        let run = document
            .entities
            .iter()
            .find(|entity| {
                entity.canonical_name == "run"
                    && entity.kind == EntityKind::Function
                    && entity.evidence.source.as_ref().unwrap().span().file() == client
            })
            .unwrap();
        let provider_source = fs::read_to_string(&provider).unwrap();
        for (name, written) in [
            (
                "renamed",
                exact_named.then_some((implementation, EntityKind::Function)),
            ),
            (
                "arrow",
                exact_arrow.then_some(("() => 2", EntityKind::Closure)),
            ),
            ("fallback", None),
        ] {
            let at = CLIENT.find(&format!("{name}()")).unwrap();
            let site = |role| {
                let found = document
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.file == client
                            && site.role == role
                            && site.source.span().start_byte() == at as u64
                            && site.source.span().end_byte() == (at + name.len()) as u64
                    })
                    .collect::<Vec<_>>();
                assert_eq!(found.len(), 1, "{name} {role:?} {found:?}");
                found[0]
            };
            let read = site(OccurrenceRole::Read);
            let reference = site(OccurrenceRole::Reference);
            let call = site(OccurrenceRole::CallSite);
            assert_eq!(read.target, reference.target, "{name}");
            let OccurrenceTarget::Resolved { symbol: variable } = read.target else {
                panic!("{name} has no lexical read: {read:?}");
            };
            assert!(document.entities.iter().any(|entity| {
                entity.id == variable
                    && entity.canonical_name == name
                    && entity.kind == EntityKind::Variable
            }));
            assert_eq!(call.enclosing, Some(run.id));
            let exact = match written {
                Some((text, kind)) => {
                    let lo = provider_source.find(text).unwrap();
                    let hi = lo + text.len();
                    let target = document
                        .entities
                        .iter()
                        .find(|entity| {
                            entity.kind == kind
                                && entity.evidence.source.as_ref().is_some_and(|source| {
                                    let span = source.span();
                                    span.file() == provider_file
                                        && span.start_byte() == lo as u64
                                        && span.end_byte() == hi as u64
                                })
                        })
                        .unwrap_or_else(|| panic!("Missing written callable {text}"));
                    assert_eq!(
                        call.target,
                        OccurrenceTarget::Resolved { symbol: target.id }
                    );
                    target.id
                }
                None => {
                    assert_eq!(
                        call.target,
                        OccurrenceTarget::Resolved { symbol: variable },
                        "{name}"
                    );
                    variable
                }
            };
            let edges = document
                .relations
                .iter()
                .filter(|edge| {
                    edge.predicate == RelationPredicate::Calls
                        && edge.evidence.source.as_ref() == Some(&call.source)
                })
                .map(|edge| (edge.subject, edge.object))
                .collect::<Vec<_>>();
            let target = RelationEndpoint::Entity(exact);
            assert!(
                edges.contains(&(RelationEndpoint::Occurrence(call.id), target)),
                "{name} {edges:?}"
            );
            assert!(
                edges.iter().all(|(_, actual)| *actual == target),
                "{name} {edges:?}"
            );
            if written.is_some() {
                assert_eq!(edges.len(), 2, "{name} {edges:?}");
                assert!(
                    edges.contains(&(RelationEndpoint::Entity(run.id), target)),
                    "{name} {edges:?}"
                );
            }
        }
        receipt.generation
    };

    let original = observe(&mut service, IMPLEMENTATION, true, true);
    assert_eq!(observe(&mut service, IMPLEMENTATION, true, true), original);

    let edited_implementation = IMPLEMENTATION.replace("selected", "updated");
    let edited = PROVIDER
        .replace(IMPLEMENTATION, &edited_implementation)
        .replace("written: selected", "written: updated");
    fs::write(&provider, &edited).unwrap();
    assert_ne!(
        observe(&mut service, &edited_implementation, true, true),
        original
    );

    for (source, arrow) in [
        (
            PROVIDER.replace("  return {", "  selected = async () => 3;\n  return {"),
            true,
        ),
        (
            format!(
                "{PROVIDER}\ncreate = function () {{ return {{ written: () => 4, arrow: () => 5 }}; }};\n"
            ),
            false,
        ),
        (
            PROVIDER.replace("written: selected", "get written() { return selected; }"),
            false,
        ),
        (
            PROVIDER.replace("  return {", "  if (Math.random()) return {};\n  return {"),
            false,
        ),
    ] {
        fs::write(&provider, source).unwrap();
        observe(&mut service, IMPLEMENTATION, false, arrow);
    }

    fs::write(&provider, PROVIDER).unwrap();
    observe(&mut service, IMPLEMENTATION, true, true);
}

#[test]
fn typescript_const_factory_dispatch_selects_literal_arguments_and_written_bodies() {
    const ENTRY: &str = concat!(
        "import invoke, { scalar, choose, shared, asserted } from './provider';\n",
        "export function run(flag: boolean) {\n",
        "  const named = scalar();\n",
        "  const transparent = asserted();\n",
        "  const enabled = choose(true);\n",
        "  const disabled = choose(false);\n",
        "  const omitted = choose();\n",
        "  const runtime = choose(flag);\n",
        "  named(); transparent(); enabled(); disabled(); omitted(); runtime(); shared(); invoke();\n",
        "}\n",
    );
    const DECLARATIONS: &str = concat!(
        "export function scalar() { return function handle() { return 12; }; }\n",
        "export function asserted() { return ((function () { return 18; }) as () => number)!; }\n",
        "export function choose(flag?: boolean) { return flag ? () => 15 : () => 16; }\n",
        "export const shared = scalar();\n",
        "const defaultBody = () => 17;\n",
        "export default defaultBody;\n",
    );

    let source = durable_test_tempdir();
    let storage = durable_test_tempdir();
    write_language_fixture(
        source.path(),
        &[("client.ts", ENTRY), ("provider.ts", DECLARATIONS)],
    );
    let paths = rootlight_runtime::RuntimePaths::new(
        storage.path().join("state"),
        storage.path().join("runtime"),
    )
    .unwrap();
    paths.prepare_owner().unwrap();
    let mut service = FirstSliceService::new_durable_with_project_analyzer(
        2,
        paths.state_dir(),
        Arc::new(SourceBackedModuleNamesProject),
        &deadline(),
    )
    .unwrap();
    let provider = source.path().join("provider.ts");
    for written_flag in [false, true, false] {
        let written = if written_flag {
            DECLARATIONS.replace("return flag ?", "flag = false; return flag ?")
        } else {
            DECLARATIONS.to_owned()
        };
        fs::write(&provider, &written).unwrap();
        let receipt = service
            .index_repository_with_mode(source.path(), FirstSliceIndexMode::Deep, &deadline())
            .unwrap();
        let snapshot = service
            .loaded_generation_snapshot(receipt.generation)
            .unwrap();
        let document = snapshot.document();
        let run = document
            .entities
            .iter()
            .find(|entity| entity.canonical_name == "run" && entity.kind == EntityKind::Function)
            .unwrap();
        let provider_file = document
            .files
            .iter()
            .find(|file| file.path == "provider.ts")
            .unwrap()
            .id;
        let client_file = document
            .files
            .iter()
            .find(|file| file.path == "client.ts")
            .unwrap()
            .id;
        let named = Some("function handle() { return 12; }");
        let positive = (!written_flag).then_some("() => 15");
        let negative = (!written_flag).then_some("() => 16");
        for (name, body) in [
            ("named", named),
            ("transparent", Some("function () { return 18; }")),
            ("enabled", positive),
            ("disabled", negative),
            ("omitted", negative),
            ("runtime", None),
            ("shared", named),
            ("invoke", Some("() => 17")),
        ] {
            let at = ENTRY.rfind(&format!("{name}()")).unwrap();
            let site = |role| {
                let found: Vec<_> = document
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == role
                            && site.file == client_file
                            && site.source.span().start_byte() == at as u64
                            && site.source.span().end_byte() == (at + name.len()) as u64
                    })
                    .collect();
                assert_eq!(found.len(), 1, "{name} {role:?} {found:?}");
                found[0]
            };
            let call = site(OccurrenceRole::CallSite);
            let lexical = site(OccurrenceRole::Read);
            let reference = site(OccurrenceRole::Reference);
            assert_eq!(call.enclosing, Some(run.id));
            let OccurrenceTarget::Resolved { symbol: baseline } = lexical.target else {
                panic!("{name} lexical Read missing: {lexical:?}");
            };
            if matches!(name, "shared" | "invoke") {
                let binding_name = if name == "shared" {
                    name
                } else {
                    "defaultBody"
                };
                assert!(
                    document
                        .entities
                        .iter()
                        .any(|entity| entity.id == baseline && entity.kind == EntityKind::Import)
                );
                let OccurrenceTarget::Resolved { symbol: reference } = reference.target else {
                    panic!("Expected an exact Reference to the exported value");
                };
                assert!(document.entities.iter().any(|entity| entity.id == reference
                    && entity.kind == EntityKind::Variable
                    && entity.canonical_name == binding_name
                    && entity.evidence.source.as_ref().unwrap().span().file() == provider_file));
            } else {
                assert_eq!(lexical.target, reference.target);
            }
            let Some(body) = body else {
                assert!(
                    matches!(call.target, OccurrenceTarget::Unresolved { .. }),
                    "{call:?}"
                );
                assert!(!document.relations.iter().any(|edge| {
                    edge.predicate == RelationPredicate::Calls
                        && edge.evidence.source.as_ref() == Some(&call.source)
                }));
                continue;
            };
            let start = written.find(body).unwrap();
            let end = start + body.len();
            let expected_kind = if Some(body) == named {
                EntityKind::Function
            } else {
                EntityKind::Closure
            };
            let expected: Vec<_> = document
                .entities
                .iter()
                .filter(|entity| {
                    entity.kind == expected_kind
                        && entity.evidence.source.as_ref().is_some_and(|source| {
                            let span = source.span();
                            span.file() == provider_file
                                && span.start_byte() == start as u64
                                && span.end_byte() == end as u64
                        })
                })
                .collect();
            assert_eq!(
                expected.len(),
                1,
                "{name} written target {body} {expected:?}"
            );
            let target = expected[0].id;
            assert_eq!(
                call.target,
                OccurrenceTarget::Resolved { symbol: target },
                "{name}: {call:?}"
            );
            let subjects: BTreeSet<_> = document
                .relations
                .iter()
                .filter(|edge| {
                    edge.predicate == RelationPredicate::Calls
                        && edge.evidence.source.as_ref() == Some(&call.source)
                        && edge.object == RelationEndpoint::Entity(target)
                })
                .map(|edge| edge.subject)
                .collect();
            assert_eq!(
                subjects,
                BTreeSet::from([
                    RelationEndpoint::Occurrence(call.id),
                    RelationEndpoint::Entity(run.id),
                ]),
                "{name}"
            );
        }
    }
}

#[test]
fn typescript_forwarded_object_dispatch_selects_a_written_method() {
    const USE: &str = concat!(
        "import { create } from './factory';\n",
        "export function run() { const { execute: invoke } = create(); return invoke(); }\n",
    );
    const FACTORY: &str = concat!(
        "import { create as provider } from './provider';\n",
        "export function create() { return provider(); }\n",
        "function record(value: unknown) { return value; }\n",
        "export const entry = record(create);\n",
    );
    const METHOD: &str = "execute() { return 31; }";
    const PROVIDER: &str = "export function create() { return { execute() { return 31; } }; }\n";

    let source = durable_test_tempdir();
    let storage = durable_test_tempdir();
    write_language_fixture(
        source.path(),
        &[
            ("use.ts", USE),
            ("factory.ts", FACTORY),
            ("provider.ts", PROVIDER),
        ],
    );
    let paths = rootlight_runtime::RuntimePaths::new(
        storage.path().join("state"),
        storage.path().join("runtime"),
    )
    .unwrap();
    paths.prepare_owner().unwrap();
    let mut service = FirstSliceService::new_durable_with_project_analyzer(
        2,
        paths.state_dir(),
        Arc::new(SourceBackedModuleNamesProject),
        &deadline(),
    )
    .unwrap();

    let replacement = PROVIDER.replace(METHOD, "get execute() { return () => 99; }");
    let alternative = FACTORY.replace(
        "return provider();",
        "if (Math.random()) return {}; return provider();",
    );
    for (wrapper, implementation, target_needed) in [
        (FACTORY, PROVIDER, true),
        (FACTORY, replacement.as_str(), false),
        (alternative.as_str(), PROVIDER, false),
        (FACTORY, PROVIDER, true),
    ] {
        fs::write(source.path().join("factory.ts"), wrapper).unwrap();
        fs::write(source.path().join("provider.ts"), implementation).unwrap();
        let receipt = service
            .index_repository_with_mode(source.path(), FirstSliceIndexMode::Deep, &deadline())
            .unwrap();
        let snapshot = service
            .loaded_generation_snapshot(receipt.generation)
            .unwrap();
        let document = snapshot.document();
        let file = |path| document.files.iter().find(|f| f.path == path).unwrap().id;
        let consumer = file("use.ts");
        let provider = file("provider.ts");
        let caller = USE.find("invoke()").unwrap() as u64;
        let site = |role| {
            let sites: Vec<_> = document
                .occurrences
                .iter()
                .filter(|site| {
                    let span = site.source.span();
                    site.role == role
                        && span.file() == consumer
                        && span.start_byte() == caller
                        && span.end_byte() == caller + 6
                })
                .collect();
            assert_eq!(sites.len(), 1, "{role:?} {sites:?}");
            sites[0]
        };
        let read = site(OccurrenceRole::Read);
        let reference = site(OccurrenceRole::Reference);
        let call = site(OccurrenceRole::CallSite);
        assert_eq!(read.target, reference.target);
        let OccurrenceTarget::Resolved { symbol: variable } = read.target else {
            panic!("Missing the exact destructured binding {read:?}");
        };
        assert!(document.entities.iter().any(|entity| entity.id == variable
            && entity.kind == EntityKind::Variable
            && entity.canonical_name == "invoke"));

        let target = if target_needed {
            let lo = implementation.find(METHOD).unwrap() as u64;
            let method = document
                .entities
                .iter()
                .find(|entity| {
                    entity.kind == EntityKind::Method
                        && entity.canonical_name == "execute"
                        && entity.evidence.source.as_ref().is_some_and(|source| {
                            let span = source.span();
                            span.file() == provider
                                && span.start_byte() == lo
                                && span.end_byte() == lo + METHOD.len() as u64
                        })
                })
                .expect("Missing the exact returned method");
            method.id
        } else {
            variable
        };
        assert_eq!(call.target, OccurrenceTarget::Resolved { symbol: target });
        let edges: BTreeSet<_> = document
            .relations
            .iter()
            .filter(|edge| {
                edge.predicate == RelationPredicate::Calls
                    && edge.evidence.source.as_ref() == Some(&call.source)
            })
            .map(|edge| (edge.subject, edge.object))
            .collect();
        if target_needed {
            let enclosing = call.enclosing.unwrap();
            assert_eq!(
                edges,
                BTreeSet::from([
                    (
                        RelationEndpoint::Occurrence(call.id),
                        RelationEndpoint::Entity(target)
                    ),
                    (
                        RelationEndpoint::Entity(enclosing),
                        RelationEndpoint::Entity(target)
                    ),
                ])
            );
        } else {
            assert!(
                edges
                    .iter()
                    .all(|(_, object)| *object == RelationEndpoint::Entity(variable))
            );
        }
    }
}

#[test]
fn typescript_composed_factory_dispatch_uses_exported_destructured_callables() {
    const FACTORY: &str = concat!(
        "function wrap(value: () => number) { return function invoke() { return value(); }; }\n",
        "export function seed() {\n",
        "  return function prepare() {\n",
        "    function calculate() { return 61; }\n",
        "    return { calculate, wrapped: wrap(calculate) };\n",
        "  };\n",
        "}\n",
    );
    const EXPORTS: &str = concat!(
        "import { seed } from './provider';\n",
        "const initialize = seed();\n",
        "export const { calculate, wrapped } = initialize();\n",
    );
    const ENTRY: &str = concat!(
        "import { calculate as compute, wrapped } from './factory';\n",
        "export function run() { return compute() + wrapped(); }\n",
    );
    let source = durable_test_tempdir();
    let storage = durable_test_tempdir();
    write_language_fixture(
        source.path(),
        &[
            ("entry.ts", ENTRY),
            ("factory.ts", EXPORTS),
            ("provider.ts", FACTORY),
        ],
    );
    let paths = rootlight_runtime::RuntimePaths::new(
        storage.path().join("state"),
        storage.path().join("runtime"),
    )
    .unwrap();
    paths.prepare_owner().unwrap();
    let mut service = FirstSliceService::new_durable_with_project_analyzer(
        2,
        paths.state_dir(),
        Arc::new(SourceBackedModuleNamesProject),
        &deadline(),
    )
    .unwrap();
    let edit = FACTORY.replace("return 61;", "return 67;");
    for provider in [FACTORY, edit.as_str(), FACTORY] {
        fs::write(source.path().join("provider.ts"), provider).unwrap();
        let receipt = service
            .index_repository_with_mode(source.path(), FirstSliceIndexMode::Deep, &deadline())
            .unwrap();
        let snapshot = service
            .loaded_generation_snapshot(receipt.generation)
            .unwrap();
        let doc = snapshot.document();
        let file = |path| doc.files.iter().find(|f| f.path == path).unwrap().id;
        for (call, implementation) in [
            (
                "compute",
                if provider == FACTORY {
                    "function calculate() { return 61; }"
                } else {
                    "function calculate() { return 67; }"
                },
            ),
            ("wrapped", "function invoke() { return value(); }"),
        ] {
            let start = ENTRY.find(&format!("{call}()")).unwrap() as u64;
            let written = provider.find(implementation).unwrap() as u64;
            let matching: Vec<_> = doc
                .entities
                .iter()
                .filter(|entity| {
                    entity.kind == EntityKind::Function
                        && entity.evidence.source.as_ref().is_some_and(|src| {
                            let span = src.span();
                            span.file() == file("provider.ts")
                                && span.start_byte() == written
                                && span.end_byte() == written + implementation.len() as u64
                        })
                })
                .collect();
            assert_eq!(matching.len(), 1, "{implementation}");
            let site = doc
                .occurrences
                .iter()
                .find(|site| {
                    let span = site.source.span();
                    site.role == OccurrenceRole::CallSite
                        && span.file() == file("entry.ts")
                        && span.start_byte() == start
                        && span.end_byte() == start + call.len() as u64
                })
                .unwrap();
            assert_eq!(
                site.target,
                OccurrenceTarget::Resolved {
                    symbol: matching[0].id
                },
                "{call}"
            );
            assert!(doc.relations.iter().any(|edge| {
                edge.subject == RelationEndpoint::Occurrence(site.id)
                    && edge.predicate == RelationPredicate::Calls
                    && edge.object == RelationEndpoint::Entity(matching[0].id)
                    && edge.evidence.source.as_ref() == Some(&site.source)
            }));
        }
    }
}

#[test]
fn typescript_caller_supplied_destructured_members_preserve_the_binding() {
    const PROGRAM: &str = concat!(
        "export function run(input: { fulfill: () => void }, ",
        "factory: () => { dispatch: () => void }, envelope: { options: { read: () => void } }) {\n",
        "  input = { fulfill: input.fulfill };\n",
        "  const { fulfill } = input;\n",
        "  const { dispatch } = factory();\n",
        "  const { read } = envelope.options;\n",
        "  fulfill(); dispatch(); read();\n",
        "}\n",
    );
    let source = durable_test_tempdir();
    let storage = durable_test_tempdir();
    write_language_fixture(source.path(), &[("program.ts", PROGRAM)]);
    let paths = rootlight_runtime::RuntimePaths::new(
        storage.path().join("state"),
        storage.path().join("runtime"),
    )
    .unwrap();
    paths.prepare_owner().unwrap();
    let mut service = FirstSliceService::new_durable_with_project_analyzer(
        2,
        paths.state_dir(),
        Arc::new(SourceBackedModuleNamesProject),
        &deadline(),
    )
    .unwrap();
    let receipt = service
        .index_repository_with_mode(source.path(), FirstSliceIndexMode::Deep, &deadline())
        .unwrap();
    let snapshot = service
        .loaded_generation_snapshot(receipt.generation)
        .unwrap();
    let doc = snapshot.document();
    for name in ["fulfill", "dispatch", "read"] {
        let written = PROGRAM.rfind(&format!("{name}()")).unwrap() as u64;
        let observe = |role| {
            doc.occurrences
                .iter()
                .find(|site| {
                    let span = site.source.span();
                    site.role == role
                        && span.start_byte() == written
                        && span.end_byte() == written + name.len() as u64
                })
                .unwrap()
        };
        let read = observe(OccurrenceRole::Read);
        let reference = observe(OccurrenceRole::Reference);
        let call = observe(OccurrenceRole::CallSite);
        assert_eq!(read.target, reference.target);
        let OccurrenceTarget::Resolved { symbol } = read.target else {
            panic!("Missing the lexical binding for {name}");
        };
        assert!(
            doc.entities.iter().any(|e| e.id == symbol
                && e.kind == EntityKind::Variable
                && e.canonical_name == name)
        );
        assert!(
            matches!(call.target, OccurrenceTarget::Unresolved { .. }),
            "{name} {call:?}"
        );
        assert!(
            !doc.relations
                .iter()
                .any(|edge| edge.predicate == RelationPredicate::Calls
                    && edge.evidence.source.as_ref() == Some(&call.source))
        );
    }
}

#[test]
fn typescript_factory_targets_link_the_actual_lexical_callable_owner() {
    const PROGRAM: &str = concat!(
        "export function make() { return () => 83; }\n",
        "const execute = make();\n",
        "export const initialize = () => execute();\n",
        "const holder: { invoke?: () => number } = {};\n",
        "holder.invoke = function () { const value = execute(); return value; };\n",
    );
    let source = durable_test_tempdir();
    let storage = durable_test_tempdir();
    write_language_fixture(source.path(), &[("program.ts", PROGRAM)]);
    let paths = rootlight_runtime::RuntimePaths::new(
        storage.path().join("state"),
        storage.path().join("runtime"),
    )
    .unwrap();
    paths.prepare_owner().unwrap();
    let mut service = FirstSliceService::new_durable_with_project_analyzer(
        2,
        paths.state_dir(),
        Arc::new(SourceBackedModuleNamesProject),
        &deadline(),
    )
    .unwrap();
    let receipt = service
        .index_repository_with_mode(source.path(), FirstSliceIndexMode::Deep, &deadline())
        .unwrap();
    let snapshot = service
        .loaded_generation_snapshot(receipt.generation)
        .unwrap();
    let doc = snapshot.document();
    let closure = |written: &str| {
        let start = PROGRAM.find(written).unwrap() as u64;
        let found: Vec<_> = doc
            .entities
            .iter()
            .filter(|entity| {
                entity.kind == EntityKind::Closure
                    && entity.evidence.source.as_ref().is_some_and(|source| {
                        let span = source.span();
                        span.start_byte() == start
                            && span.end_byte() == start + written.len() as u64
                    })
            })
            .collect();
        assert_eq!(found.len(), 1, "{written}");
        found[0].id
    };
    let target = closure("() => 83");
    for written in [
        "() => execute()",
        "function () { const value = execute(); return value; }",
    ] {
        let at = (PROGRAM.find(written).unwrap() + written.find("execute()").unwrap()) as u64;
        let site = doc
            .occurrences
            .iter()
            .find(|site| {
                let span = site.source.span();
                site.role == OccurrenceRole::CallSite
                    && span.start_byte() == at
                    && span.end_byte() == at + "execute".len() as u64
            })
            .unwrap();
        let owner = closure(written);
        assert_eq!(site.enclosing, Some(owner), "{written}");
        assert_eq!(site.target, OccurrenceTarget::Resolved { symbol: target });
        let edges: BTreeSet<_> = doc
            .relations
            .iter()
            .filter(|edge| {
                edge.predicate == RelationPredicate::Calls
                    && edge.evidence.source.as_ref() == Some(&site.source)
            })
            .map(|edge| (edge.subject, edge.object))
            .collect();
        assert_eq!(
            edges,
            BTreeSet::from([
                (
                    RelationEndpoint::Occurrence(site.id),
                    RelationEndpoint::Entity(target)
                ),
                (
                    RelationEndpoint::Entity(owner),
                    RelationEndpoint::Entity(target)
                )
            ])
        );
    }
}

#[test]
fn factory_result_calls_preserve_lexical_identity_and_withdraw_unproved_dispatch() {
    let source = durable_test_tempdir();
    let storage = durable_test_tempdir();
    let original = "export function build() { return (value: number) => value; }\n";
    let edited = "export function build(value?: (n: number) => number) { return value; }\n";
    let client = concat!(
        "import { build } from './provider';\n",
        "export function useFactory(input: { build(): (n: number) => number }) {\n",
        "  const local = build();\n",
        "  const external = input.build();\n",
        "  return local(1) + external(2);\n",
        "}\n",
    );
    write_language_fixture(
        source.path(),
        &[("client.ts", client), ("provider.ts", original)],
    );
    let paths = rootlight_runtime::RuntimePaths::new(
        storage.path().join("state"),
        storage.path().join("runtime"),
    )
    .unwrap();
    paths.prepare_owner().unwrap();
    let mut service = FirstSliceService::new_durable_with_project_analyzer(
        2,
        paths.state_dir(),
        Arc::new(SourceBackedModuleNamesProject),
        &deadline(),
    )
    .unwrap();
    for (provider, known) in [(original, true), (edited, false), (original, true)] {
        fs::write(source.path().join("provider.ts"), provider).unwrap();
        let receipt = service
            .index_repository_with_mode(source.path(), FirstSliceIndexMode::Deep, &deadline())
            .unwrap();
        let snapshot = service
            .loaded_generation_snapshot(receipt.generation)
            .unwrap();
        let doc = snapshot.document();
        let file = doc.files.iter().find(|f| f.path == "client.ts").unwrap().id;
        let provider_file = doc
            .files
            .iter()
            .find(|f| f.path == "provider.ts")
            .unwrap()
            .id;
        for (name, literal) in [("local", known), ("external", false)] {
            let at = client.find(&format!("{name}(")).unwrap() as u64;
            let role = |role| {
                doc.occurrences
                    .iter()
                    .find(|site| {
                        site.file == file
                            && site.source.span().start_byte() == at
                            && site.source.span().end_byte() == at + name.len() as u64
                            && site.role == role
                    })
                    .unwrap()
            };
            let read = role(OccurrenceRole::Read);
            let reference = role(OccurrenceRole::Reference);
            let call = role(OccurrenceRole::CallSite);
            assert_eq!(read.target, reference.target);
            assert!(matches!(read.target, OccurrenceTarget::Resolved { .. }));
            let dispatch = doc
                .relations
                .iter()
                .filter(|edge| {
                    edge.subject == RelationEndpoint::Occurrence(call.id)
                        && matches!(
                            edge.predicate,
                            RelationPredicate::Calls | RelationPredicate::DispatchCandidate
                        )
                })
                .collect::<Vec<_>>();
            if literal {
                let body = doc
                    .entities
                    .iter()
                    .find(|row| {
                        row.kind == EntityKind::Closure
                            && row
                                .evidence
                                .source
                                .as_ref()
                                .is_some_and(|s| s.span().file() == provider_file)
                    })
                    .unwrap();
                assert_eq!(call.target, OccurrenceTarget::Resolved { symbol: body.id });
                let [edge] = dispatch.as_slice() else {
                    panic!("one exact invocation is expected")
                };
                assert_eq!(edge.object, RelationEndpoint::Entity(body.id));
                assert_eq!(edge.predicate, RelationPredicate::Calls);
            } else {
                assert!(matches!(call.target, OccurrenceTarget::Unresolved { .. }));
                assert!(dispatch.is_empty());
                assert!(
                    doc.relations
                        .iter()
                        .all(|edge| edge.predicate != RelationPredicate::Calls
                            || edge.evidence.source != call.evidence.source)
                );
                assert!(doc.provenance.iter().any(|row| row.id == call.provenance
                    && row.rule.as_deref()
                        == Some("typescript.factory-result-target-unavailable/1")));
            }
        }
    }
}
