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
        "import invoke, { scalar, choose, shared } from './provider';\n",
        "export function run(flag: boolean) {\n",
        "  const named = scalar();\n",
        "  const enabled = choose(true);\n",
        "  const disabled = choose(false);\n",
        "  const omitted = choose();\n",
        "  const runtime = choose(flag);\n",
        "  named(); enabled(); disabled(); omitted(); runtime(); shared(); invoke();\n",
        "}\n",
    );
    const DECLARATIONS: &str = concat!(
        "export function scalar() { return function handle() { return 12; }; }\n",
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
            if name == "runtime" && !written_flag {
                assert!(
                    matches!(call.target, OccurrenceTarget::Unresolved { .. }),
                    "{call:?}"
                );
                assert!(!document.relations.iter().any(|edge| {
                    edge.predicate == RelationPredicate::Calls
                        && edge.evidence.source.as_ref() == Some(&call.source)
                }));
                continue;
            }
            let target = if let Some(body) = body {
                let start = written.find(body).unwrap();
                let end = start + body.len();
                let expected_kind = if body.starts_with("function") {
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
                expected[0].id
            } else {
                baseline
            };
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
            assert!(
                subjects.contains(&RelationEndpoint::Occurrence(call.id)),
                "{name}"
            );
            if body.is_some() {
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
}
