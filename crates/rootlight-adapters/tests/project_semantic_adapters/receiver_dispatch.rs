//! Local runtime receivers must remain distinct from module namespace bindings.
//! Method-name candidates retain uncertainty; import shadows never become exact calls.

use super::*;

#[test]
fn local_receivers_preserve_zero_one_and_many_uncertain_method_candidates() {
    for (language, parameter) in [
        (SemanticProjectLanguage::JavaScript, "receiver"),
        (
            SemanticProjectLanguage::TypeScript,
            "receiver: Left | Right",
        ),
    ] {
        let source = format!(
            "import {{Left, Right}} from './library'; function run({parameter}) {{ receiver.absent(); receiver.single(); receiver.shared(); }}"
        );
        let library = "export class Left { single() {} shared() {} } export class Right { shared() {} } export function shared() {}";
        let fixture = ProjectFixture::new(
            ["src/main.ts", "src/library.ts"],
            [source.as_str(), library],
            language,
        );
        let output = analyze_with_real_parser(&fixture);
        let document = output.document();
        for (name, expected) in [("absent", 0), ("single", 1), ("shared", 2)] {
            let call = document
                .occurrences
                .iter()
                .find(|occurrence| {
                    occurrence.file == fixture.snapshots[0].file()
                        && occurrence.role == OccurrenceRole::CallSite
                        && occurrence.syntactic_text_hash == content_hash(name.as_bytes())
                })
                .unwrap();
            assert_eq!(
                call.syntax_kind,
                format!(
                    "{}.member_call.call",
                    if language == SemanticProjectLanguage::TypeScript {
                        "typescript"
                    } else {
                        "javascript"
                    }
                )
            );
            assert_eq!(call.source.content_hash(), content_hash(source.as_bytes()));
            assert!(!document.relations.iter().any(|relation| {
                relation.subject == rootlight_ir::RelationEndpoint::Occurrence(call.id)
                    && relation.predicate == RelationPredicate::Calls
            }));
            if expected == 0 {
                assert!(matches!(call.target, OccurrenceTarget::Unresolved { .. }));
                continue;
            }
            let OccurrenceTarget::Candidates {
                symbols,
                total_count,
                completeness,
            } = &call.target
            else {
                panic!(
                    "{language:?} {name}: method possibilities must remain uncertain: {:?}",
                    call.target
                );
            };
            assert_eq!(symbols.len(), expected);
            assert_eq!(*total_count, u64::try_from(expected).unwrap());
            assert_eq!(*completeness, CoverageStatus::Unknown);
            for symbol in symbols {
                let target = document
                    .entities
                    .iter()
                    .find(|entity| entity.id == *symbol)
                    .unwrap();
                assert_eq!(target.kind, EntityKind::Method);
                assert_eq!(
                    target.evidence.source.as_ref().unwrap().span().file(),
                    fixture.snapshots[1].file()
                );
                assert_eq!(
                    target.evidence.source.as_ref().unwrap().content_hash(),
                    content_hash(library.as_bytes())
                );
                assert!(document.relations.iter().any(|relation| {
                    relation.subject == rootlight_ir::RelationEndpoint::Occurrence(call.id)
                        && relation.object == rootlight_ir::RelationEndpoint::Entity(*symbol)
                        && relation.predicate == RelationPredicate::DispatchCandidate
                        && relation.evidence.source.as_ref() == Some(&call.source)
                }));
            }
            assert!(
                document
                    .skipped_regions
                    .iter()
                    .any(|gap| gap.source.span() == call.source.span())
            );
        }
    }
}

#[test]
fn shadowed_module_roots_never_rebind_to_imported_functions() {
    for language in [
        SemanticProjectLanguage::JavaScript,
        SemanticProjectLanguage::TypeScript,
    ] {
        for source in [
            "import * as receiver from './library'; function run(receiver) { receiver.shared(); }",
            "import {Left as receiver} from './library'; function run(receiver) { receiver.shared(); }",
            "import {Left} from './library'; function run(receiver) { return receiver.shared; }",
        ] {
            let fixture = ProjectFixture::new(
                ["src/main.ts", "src/library.ts"],
                [
                    source,
                    "export function shared() {} export class Left { shared() {} }",
                ],
                language,
            );
            let output = analyze_with_real_parser(&fixture);
            let start = u64::try_from(source.rfind("shared").unwrap()).unwrap();
            let occurrence = output
                .document()
                .occurrences
                .iter()
                .find(|occurrence| {
                    occurrence.file == fixture.snapshots[0].file()
                        && occurrence.source.span().start_byte() == start
                })
                .unwrap();
            if occurrence.role == OccurrenceRole::CallSite {
                let OccurrenceTarget::Candidates {
                    symbols,
                    total_count: 1,
                    completeness: CoverageStatus::Unknown,
                } = &occurrence.target
                else {
                    panic!("a shadowed module root remains a runtime receiver: {occurrence:?}");
                };
                assert_eq!(symbols.len(), 1);
                assert!(
                    output
                        .document()
                        .entities
                        .iter()
                        .any(|entity| entity.id == symbols[0] && entity.kind == EntityKind::Method)
                );
                assert!(
                    !output
                        .document()
                        .relations
                        .iter()
                        .any(|relation| relation.subject
                            == rootlight_ir::RelationEndpoint::Occurrence(occurrence.id)
                            && relation.predicate == RelationPredicate::Calls)
                );
            } else {
                assert!(
                    matches!(occurrence.target, OccurrenceTarget::Unresolved { .. }),
                    "{source}: {occurrence:?}"
                );
            }
            assert!(
                output
                    .document()
                    .skipped_regions
                    .iter()
                    .any(|gap| gap.source.span() == occurrence.source.span())
            );
        }
    }
}

#[test]
fn bounded_member_candidates_choose_the_same_written_subset_across_repository_ids() {
    for language in [
        SemanticProjectLanguage::JavaScript,
        SemanticProjectLanguage::TypeScript,
    ] {
        let extension = if language == SemanticProjectLanguage::JavaScript {
            "js"
        } else {
            "ts"
        };
        let entry = "import * as Space from './z'; function direct() {} export function run(receiver) { receiver.shared(); Space.shared(); direct(); }";
        let first = (0..4)
            .map(|index| format!("export class First{index} {{ shared() {{}} }}\n"))
            .collect::<String>();
        let last = (0..4)
            .map(|index| format!("export class Last{index} {{ shared() {{}} }}\n"))
            .collect::<String>()
            + "export function shared() {}\n";
        let paths = vec![
            format!("src/main.{extension}"),
            format!("src/a.{extension}"),
            format!("src/z.{extension}"),
        ];
        let authored = vec![entry.to_owned(), first.clone(), last.clone()];
        for repository_byte in [0x17, 0xe9] {
            let fixture = ProjectFixture::new_owned_with_repository(
                paths.clone(),
                authored.clone(),
                language,
                RepositoryId::from_bytes([repository_byte; 16]),
            );
            for maximum in [4, 8] {
                let mut ir = IrLimits::default();
                ir.max_nested_items_per_record = maximum;
                let output = analyze_with_real_parser_limits(
                    &fixture,
                    &real_parser_limits_with_project_files_and_ir(16, ir),
                );
                let document = output.document();
                let start = u64::try_from(entry.find("receiver.shared").unwrap()).unwrap();
                let call = document
                    .occurrences
                    .iter()
                    .find(|site| {
                        site.role == OccurrenceRole::CallSite
                            && site.file == fixture.snapshots[0].file()
                            && site.source.span().start_byte() == start
                    })
                    .unwrap();
                let OccurrenceTarget::Candidates {
                    symbols,
                    total_count,
                    completeness,
                } = &call.target
                else {
                    panic!("runtime member possibilities retain uncertainty");
                };
                assert_eq!(symbols.len(), maximum);
                assert_eq!(*total_count, 8);
                assert_eq!(*completeness, CoverageStatus::Unknown);
                assert!(
                    symbols.windows(2).all(|pair| pair[0] < pair[1]),
                    "wire IDs remain canonical"
                );
                let mut physical = BTreeSet::new();
                for symbol in symbols {
                    let entity = document
                        .entities
                        .iter()
                        .find(|entity| entity.id == *symbol)
                        .unwrap();
                    assert_eq!(
                        entity.kind,
                        EntityKind::Method,
                        "the same-named free Function is not eligible"
                    );
                    let reference = entity.evidence.source.as_ref().unwrap();
                    let file = fixture
                        .snapshots
                        .iter()
                        .position(|snapshot| snapshot.file() == reference.span().file())
                        .unwrap();
                    let rootlight_ir::ContainerRef::Entity(owner) = entity.container.unwrap()
                    else {
                        panic!("a written Method belongs to its exact class");
                    };
                    let owner = document
                        .entities
                        .iter()
                        .find(|entity| entity.id == owner)
                        .unwrap();
                    assert_eq!(owner.kind, EntityKind::Class);
                    assert!(matches!(file, 1 | 2));
                    let expected_source = if file == 1 { &first } else { &last };
                    let expected_start = expected_source
                        .find(&format!("export class {}", owner.canonical_name))
                        .unwrap()
                        + format!("export class {} {{ ", owner.canonical_name).len();
                    assert_eq!(
                        reference.span().start_byte(),
                        u64::try_from(expected_start).unwrap()
                    );
                    assert_eq!(
                        reference.span().end_byte(),
                        u64::try_from(expected_start + "shared() {}".len()).unwrap()
                    );
                    physical.insert((paths[file].clone(), owner.canonical_name.clone()));
                    assert!(document.relations.iter().any(|relation| relation.subject
                        == rootlight_ir::RelationEndpoint::Occurrence(call.id)
                        && relation.object == rootlight_ir::RelationEndpoint::Entity(*symbol)
                        && relation.predicate == RelationPredicate::DispatchCandidate));
                }
                let mut expected = (0..4)
                    .map(|index| (paths[1].clone(), format!("First{index}")))
                    .collect::<BTreeSet<_>>();
                if maximum == 8 {
                    expected.extend((0..4).map(|index| (paths[2].clone(), format!("Last{index}"))));
                }
                assert_eq!(
                    physical, expected,
                    "the authored physical subset must not depend on repository IDs"
                );
                for (needle, name) in [("Space.shared", "shared"), ("direct();", "direct")] {
                    let start = u64::try_from(entry.rfind(needle).unwrap()).unwrap();
                    let exact = document
                        .occurrences
                        .iter()
                        .find(|site| {
                            site.role == OccurrenceRole::CallSite
                                && site.file == fixture.snapshots[0].file()
                                && site.source.span().start_byte() == start
                        })
                        .unwrap();
                    let OccurrenceTarget::Resolved { symbol } = exact.target else {
                        panic!("namespace and bare positive controls stay exact");
                    };
                    let target = document
                        .entities
                        .iter()
                        .find(|entity| entity.id == symbol)
                        .unwrap();
                    assert_eq!(target.kind, EntityKind::Function);
                    assert_eq!(target.canonical_name, name);
                }
            }
        }
    }
}
