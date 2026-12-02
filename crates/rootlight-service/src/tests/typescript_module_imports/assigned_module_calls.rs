//! Confirms source-supported dispatch after exact writes to module bindings.

use super::*;

const PROVIDER: &str = concat!(
    "declare const gate: boolean;\n",
    "function idle() { return 0; }\n",
    "export let ready: (() => number) | undefined;\n",
    "export let notify = idle;\n",
    "export let named: (() => number) | undefined;\n",
    "if (gate) { ready = () => 3; notify = () => 4; named = function named() { return 7; }; }\n",
    "export function runLocal() { if (ready) ready(); if (named) named(); return notify(); }\n",
);
const CLIENT: &str = concat!(
    "import { ready, notify, named } from './provider';\n",
    "export function run() { if (ready) ready(); if (named) named(); return notify(); }\n",
);

#[test]
fn typescript_module_variable_dispatch_preserves_source_writes_and_uncertainty() {
    let source = durable_test_tempdir();
    write_language_fixture(
        source.path(),
        &[("client.ts", CLIENT), ("provider.ts", PROVIDER)],
    );
    let storage = durable_test_tempdir();
    let paths = rootlight_runtime::RuntimePaths::new(
        storage.path().join("state"),
        storage.path().join("runtime"),
    )
    .unwrap();
    paths.prepare_owner().unwrap();
    let mut service = FirstSliceService::new_durable_with_project_analyzer(
        4,
        paths.state_dir(),
        Arc::new(SourceBackedModuleNamesProject),
        &deadline(),
    )
    .unwrap();
    let provider = source.path().join("provider.ts");
    for program in [
        PROVIDER.to_owned(),
        PROVIDER.replace("() => 3", "() => 5"),
        PROVIDER.to_owned(),
    ] {
        fs::write(&provider, &program).unwrap();
        let receipt = service
            .index_repository_with_mode(source.path(), FirstSliceIndexMode::Deep, &deadline())
            .unwrap();
        let snapshot = service
            .loaded_generation_snapshot(receipt.generation)
            .unwrap();
        let document = snapshot.document();
        let file = |path| document.files.iter().find(|f| f.path == path).unwrap().id;
        let actor = file("provider.ts");
        let body = if program.contains("() => 5") {
            "() => 5"
        } else {
            "() => 3"
        };
        let lo = program.find(body).unwrap() as u64;
        let hi = lo + body.len() as u64;
        let written = document
            .entities
            .iter()
            .find(|entity| {
                entity.kind == EntityKind::Closure
                    && entity.evidence.source.as_ref().is_some_and(|source| {
                        let span = source.span();
                        span.file() == actor && span.start_byte() == lo && span.end_byte() == hi
                    })
            })
            .unwrap();
        let named_body = "function named() { return 7; }";
        let named_lo = program.find(named_body).unwrap() as u64;
        let named_target = document
            .entities
            .iter()
            .find(|entity| {
                matches!(entity.kind, EntityKind::Function | EntityKind::Closure)
                    && entity.evidence.source.as_ref().is_some_and(|source| {
                        let span = source.span();
                        span.file() == actor
                            && span.start_byte() == named_lo
                            && span.end_byte() == named_lo + named_body.len() as u64
                    })
            })
            .expect("missing the exact named callable body");
        let effect =
            |file: FileId, program: &str, spelling: &str, index: bool, role: OccurrenceRole| {
                let at = if index {
                    program.find(spelling).unwrap()
                } else {
                    program.rfind(spelling).unwrap()
                };
                let name_length = spelling.find(['(', ' ']).unwrap();
                let sites: Vec<_> = document
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.file == file
                            && site.role == role
                            && site.source.span().start_byte() == at as u64
                            && site.source.span().end_byte() == (at + name_length) as u64
                    })
                    .collect();
                assert_eq!(sites.len(), 1, "{spelling} {role:?} {sites:?}");
                sites[0]
            };
        for (path, caller) in [("client.ts", CLIENT), ("provider.ts", program.as_str())] {
            for (name, possible) in [
                ("ready", Some(written.id)),
                ("notify", None),
                ("named", Some(named_target.id)),
            ] {
                let spelling = format!("{name}()");
                let site = effect(
                    file(path),
                    caller,
                    &spelling,
                    false,
                    OccurrenceRole::CallSite,
                );
                let reference = effect(
                    file(path),
                    caller,
                    &spelling,
                    false,
                    OccurrenceRole::Reference,
                );
                let read = effect(file(path), caller, &spelling, false, OccurrenceRole::Read);
                let OccurrenceTarget::Resolved { symbol: variable } = reference.target else {
                    panic!("Missing written lexical target for {name}");
                };
                assert!(document.entities.iter().any(|entity| entity.id == variable
                    && entity.kind == EntityKind::Variable
                    && entity.canonical_name == name
                    && entity.evidence.source.as_ref().unwrap().span().file() == actor));
                if actor == file(path) {
                    assert_eq!(read.target, reference.target);
                }
                let changes = match name {
                    "ready" => "ready = ()",
                    "named" => "named = function",
                    _ => "notify = ()",
                };
                let write = effect(actor, &program, changes, true, OccurrenceRole::Write);
                assert_eq!(write.target, reference.target);
                let exact_edges: BTreeSet<_> = document
                    .relations
                    .iter()
                    .filter(|edge| {
                        edge.predicate == RelationPredicate::Calls
                            && edge.evidence.source.as_ref() == Some(&site.source)
                    })
                    .map(|edge| (edge.subject, edge.object))
                    .collect();
                if let Some(target) = possible {
                    assert_eq!(site.target, OccurrenceTarget::Resolved { symbol: target });
                    assert_eq!(
                        exact_edges,
                        BTreeSet::from([
                            (
                                RelationEndpoint::Occurrence(site.id),
                                RelationEndpoint::Entity(target)
                            ),
                            (
                                RelationEndpoint::Entity(site.enclosing.unwrap()),
                                RelationEndpoint::Entity(target)
                            ),
                        ])
                    );
                } else {
                    assert!(
                        matches!(site.target, OccurrenceTarget::Unresolved { .. }),
                        "{site:?}"
                    );
                    assert!(exact_edges.is_empty());
                }
            }
        }
    }
}

#[test]
fn typescript_lexical_callable_assignment_matches_one_written_body_in_its_scope() {
    const SOURCE: &str = concat!(
        "export function enclosing() {\n",
        "  let deferred: (() => number) | undefined;\n",
        "  function initialize() { deferred = () => 53; }\n",
        "  initialize();\n",
        "  if (deferred) return deferred();\n",
        "}\n",
    );
    let source = durable_test_tempdir();
    let storage = durable_test_tempdir();
    write_language_fixture(source.path(), &[("program.ts", SOURCE)]);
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
    let edit = SOURCE.replace("  initialize();", "  initialize(); deferred = () => 59;");
    for (text, exact) in [(SOURCE, true), (edit.as_str(), false), (SOURCE, true)] {
        fs::write(source.path().join("program.ts"), text).unwrap();
        let receipt = service
            .index_repository_with_mode(source.path(), FirstSliceIndexMode::Deep, &deadline())
            .unwrap();
        let snapshot = service
            .loaded_generation_snapshot(receipt.generation)
            .unwrap();
        let document = snapshot.document();
        let at = text.find("deferred()").unwrap() as u64;
        let call = document
            .occurrences
            .iter()
            .find(|site| {
                let span = site.source.span();
                site.role == OccurrenceRole::CallSite
                    && span.start_byte() == at
                    && span.end_byte() == at + "deferred".len() as u64
            })
            .unwrap();
        let written = document
            .entities
            .iter()
            .find(|entity| {
                entity.kind == EntityKind::Closure
                    && entity.evidence.source.as_ref().is_some_and(|source| {
                        let span = source.span();
                        span.start_byte() == text.find("() => 53").unwrap() as u64
                            && span.end_byte()
                                == (text.find("() => 53").unwrap() + "() => 53".len()) as u64
                    })
            })
            .unwrap();
        let edge = |subject| {
            document.relations.iter().any(|edge| {
                edge.evidence.source.as_ref() == Some(&call.source)
                    && edge.predicate == RelationPredicate::Calls
                    && edge.subject == subject
                    && edge.object == RelationEndpoint::Entity(written.id)
            })
        };
        assert_eq!(edge(RelationEndpoint::Occurrence(call.id)), exact);
        assert_eq!(
            edge(RelationEndpoint::Entity(call.enclosing.unwrap())),
            exact
        );
        assert_eq!(
            matches!(call.target,OccurrenceTarget::Resolved{symbol} if symbol==written.id),
            exact
        );
    }
}
