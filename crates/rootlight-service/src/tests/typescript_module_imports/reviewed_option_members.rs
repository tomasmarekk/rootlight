//! Exercises configured inline option candidates through edit, reload and restoration.

use super::*;
use rootlight_ir::CoverageStatus;
use serde_json::{Value, json};

const CONSTRUCTOR: &str = "function Value(options) { this._init(options); }";
const COMPONENT: &str = concat!(
    "new Value({ data: { item: 1 }, created() { ",
    "const late = () => this.item; this.item += 2; function other() { return this.item; } ",
    "return [late, other]; } })"
);
const TEMPLATE: &str = "new Value({ template: '<i/>' })";
const RULE: &str = "typescript.reviewed-vue-option-member/1";
const FORWARDED: &str = "typescript.reviewed-vue-option-forwarder/1";
const WRAPPER: &str = "function publish(options) { deliver(new Value(options), () => undefined); }";
const THROUGH_WRAPPER: &str = "publish({ data: { seen: 1 }, created() { this.seen = 3; } });";
const WRAPPER_REFUSAL: &str = "function unrelated(other, options) { return new Value(options); }";
const THROUGH_REFUSAL: &str =
    "unrelated({ data: { wrong: 1 }, created() { return this.wrong; } }, {});";
const PROJECT: &str = "/__rootlight_project__/";

fn span(text: &str, part: &str) -> Value {
    let start = text.find(part).unwrap();
    json!({ "start": start, "end": start + part.len() })
}

fn fixture(review: bool) -> (String, String) {
    let mut fixture: Value =
        serde_json::from_str(include_str!("configured_constructor_fixture.json")).unwrap();
    let mut app = String::new();
    let leaf = format!("{CONSTRUCTOR} export default Value as any;");
    for source in fixture["request"]["sources"].as_array_mut().unwrap() {
        match source["path"].as_str().unwrap() {
            "app.ts" => {
                app = source["text"]
                    .as_str()
                    .unwrap()
                    .replace("new Value()", COMPONENT);
                app.push_str(&format!(
                    "\n{TEMPLATE}.$mount();\n{WRAPPER}\n{THROUGH_WRAPPER}\n{WRAPPER_REFUSAL}\n{THROUGH_REFUSAL}"
                ));
                source["text"] = json!(app);
            }
            "leaf.ts" => source["text"] = json!(leaf),
            _ => {}
        }
    }
    let program = &mut fixture["original"]["programs"][0];
    let section = &mut program["default_function_constructions"];
    section["sites"][0]["construction"] = span(&app, COMPONENT);
    let original_site = section["sites"][0].clone();
    for wrapper in [WRAPPER, WRAPPER_REFUSAL] {
        let start = app.find(wrapper).unwrap() + wrapper.find("new Value(options)").unwrap();
        let mut site = original_site.clone();
        site["construction"] = json!({"start":start,"end":start+"new Value(options)".len()});
        site["callee"] = json!({"start":start+4,"end":start+9});
        section["sites"].as_array_mut().unwrap().push(site);
    }
    let route = &mut section["routes"][0];
    let terminal = &mut route["hops"][1];
    let assignment = span(&leaf, "export default Value as any;");
    let reference = assignment["start"].as_u64().unwrap() + "export default ".len() as u64;
    terminal["assignment"] = assignment;
    terminal["operand"] = json!({"start":reference, "end":reference+5});
    terminal["expression"] = json!({"start":reference, "end":reference+12});
    route["target"]["declaration"] = span(&leaf, CONSTRUCTOR);
    route["target"]["body"] = span(&leaf, "{ this._init(options); }");
    if review {
        let start = app.find(TEMPLATE).unwrap();
        let value = app.find("'<i/>'").unwrap();
        let endpoint = |path: &str, text: &str, needle: &str| json!({"path":format!("{PROJECT}{path}"), "span":span(text, needle)});
        program["vue_template_witnesses"] = json!([{
            "source":format!("{PROJECT}app.ts"),
            "construction":span(&app,TEMPLATE),
            "callee":{"start":start+4,"end":start+9},
            "property":span(&app,"template"),
            "literal":{"start":value,"end":value+6},
            "interior":{"start":value+1,"end":value+5},
            "entry":endpoint("entry.ts","import Value from './leaf'; export default Value;","export default Value;"),
            "runtime_installer":endpoint("leaf.ts",&leaf,"this._init(options)"),
            "compiler":endpoint("provider.ts","export class Anchor { constructor() {} }","Anchor")
        }]);
        fixture["reviewed_pins"] = json!([
            [
                "entry.ts",
                "22e621d43768df05538b13728e08dd4a2f4aad302e204b18ebe04318b5443a03"
            ],
            [
                "leaf.ts",
                "6a1ee346901b2d987eadbda9505c0a57f8aeccc1db3b65e68fe134755bf836b0"
            ],
            [
                "provider.ts",
                "dafbe32bb05ffc16f11b0c2d85f3bcff1ba6dc5e9d0765b0f18b4e980baaf20e"
            ],
        ]);
    }
    fixture["edited_leaf"] = json!(
        app.replacen("item: 1", "gone: 1", 1)
            .replacen("seen: 1", "lost: 1", 1)
    );
    fixture["edited"] = fixture["original"].clone();
    (fixture.to_string(), app)
}

#[test]
fn reviewed_options_preserve_a_written_candidate_and_respect_lexical_this() {
    for review in [false, true] {
        let (input, app) = fixture(review);
        let start = app.find("this.item").unwrap() + 5;
        let other = app.rfind("this.item").unwrap() + 5;
        let compound = app.find("this.item +=").unwrap() + 5;
        let store = app.find("this.seen =").unwrap() + 5;
        run_lifecycle(&input, "app.ts", |document, has_item| {
            let file = document
                .files
                .iter()
                .find(|file| file.path == "app.ts")
                .unwrap()
                .id;
            let at = |offset, role| {
                document
                    .occurrences
                    .iter()
                    .find(|row| {
                        row.file == file
                            && row.role == role
                            && row.source.span().start_byte() == u64::try_from(offset).unwrap()
                    })
                    .unwrap()
            };
            let reference = at(start, OccurrenceRole::Reference);
            let forwarded = at(
                app.find("this.seen").unwrap() + 5,
                OccurrenceRole::Reference,
            );
            assert!(matches!(
                at(
                    app.find("this.wrong").unwrap() + 5,
                    OccurrenceRole::Reference
                )
                .target,
                OccurrenceTarget::Unresolved { .. }
            ));
            assert!(matches!(
                at(other, OccurrenceRole::Reference).target,
                OccurrenceTarget::Unresolved { .. }
            ));
            let known = review && has_item;
            for (offset, role, predicate, definition) in [
                (
                    compound,
                    OccurrenceRole::Read,
                    RelationPredicate::Reads,
                    "item:",
                ),
                (
                    compound,
                    OccurrenceRole::Write,
                    RelationPredicate::Writes,
                    "item:",
                ),
                (
                    store,
                    OccurrenceRole::Write,
                    RelationPredicate::Writes,
                    "seen:",
                ),
            ] {
                let effect = at(offset, role);
                let links = document
                    .relations
                    .iter()
                    .filter(|edge| edge.subject == RelationEndpoint::Occurrence(effect.id))
                    .collect::<Vec<_>>();
                if known {
                    let key = at(app.find(definition).unwrap(), OccurrenceRole::Definition);
                    let OccurrenceTarget::Resolved { symbol } = key.target else {
                        panic!("expected written option member");
                    };
                    assert_eq!(
                        effect.target,
                        OccurrenceTarget::Candidates {
                            symbols: vec![symbol],
                            total_count: 1,
                            completeness: CoverageStatus::Unknown,
                        }
                    );
                    let [edge] = links.as_slice() else {
                        panic!("one member effect")
                    };
                    assert_eq!(edge.predicate, predicate);
                    assert_eq!(edge.object, RelationEndpoint::Entity(symbol));
                } else {
                    assert!(matches!(effect.target, OccurrenceTarget::Unresolved { .. }));
                    assert!(links.is_empty());
                }
            }
            if known {
                let forward_key = at(app.find("seen:").unwrap(), OccurrenceRole::Definition);
                let OccurrenceTarget::Resolved {
                    symbol: forward_field,
                } = forward_key.target
                else {
                    panic!("expected written option member supplied to the function");
                };
                assert_eq!(
                    forwarded.target,
                    OccurrenceTarget::Candidates {
                        symbols: vec![forward_field],
                        total_count: 1,
                        completeness: CoverageStatus::Unknown,
                    }
                );
                let forwarding_proof = document
                    .provenance
                    .iter()
                    .find(|row| row.id == forwarded.provenance)
                    .unwrap();
                assert_eq!(forwarding_proof.rule.as_deref(), Some(FORWARDED));
                assert!(document.relations.iter().any(|edge| {
                    edge.subject == RelationEndpoint::Occurrence(forwarded.id)
                        && edge.predicate == RelationPredicate::RefersTo
                        && edge.object == RelationEndpoint::Entity(forward_field)
                }));
                let key = at(app.find("item:").unwrap(), OccurrenceRole::Definition);
                let OccurrenceTarget::Resolved { symbol } = key.target else {
                    panic!("expected written option member");
                };
                assert_eq!(
                    reference.target,
                    OccurrenceTarget::Candidates {
                        symbols: vec![symbol],
                        total_count: 1,
                        completeness: CoverageStatus::Unknown,
                    }
                );
                let proof = document
                    .provenance
                    .iter()
                    .find(|row| row.id == reference.provenance)
                    .unwrap();
                assert_eq!(proof.rule.as_deref(), Some(RULE));
                assert!(
                    proof
                        .evidence_sources
                        .iter()
                        .any(|source| source.span() == key.source.span())
                );
                assert!(document.relations.iter().any(|edge| {
                    edge.subject == RelationEndpoint::Occurrence(reference.id)
                        && edge.predicate == RelationPredicate::RefersTo
                        && edge.object == RelationEndpoint::Entity(symbol)
                }));
            } else {
                assert!(matches!(
                    forwarded.target,
                    OccurrenceTarget::Unresolved { .. }
                ));
                assert!(matches!(
                    reference.target,
                    OccurrenceTarget::Unresolved { .. }
                ));
                assert!(!document.relations.iter().any(|edge| {
                    edge.subject == RelationEndpoint::Occurrence(reference.id)
                        && edge.predicate == RelationPredicate::RefersTo
                }));
            }
        });
    }
}

#[test]
fn reviewed_subclass_options_follow_the_written_runtime_and_decline_a_shadow() {
    let source = include_str!("configured_option_subclasses_fixture.json");
    let (active, ordinary) = {
        let fixture: Fixture = serde_json::from_str(source).unwrap();
        let app = fixture
            .request
            .sources
            .iter()
            .find(|row| row.path == "app.ts")
            .unwrap();
        (app.text.find("this.message").unwrap() + 5, app.text.clone())
    };
    let hidden = ordinary.find("this.hiding").unwrap() + 5;
    let key = ordinary.find("message:").unwrap();
    let mut changed_installation: Value = serde_json::from_str(source).unwrap();
    changed_installation["edited_leaf"] =
        changed_installation["changed_installation"]["source"].clone();
    changed_installation["edited"] = changed_installation["changed_installation"]["result"].clone();
    let mut changed_forwarding: Value = serde_json::from_str(source).unwrap();
    changed_forwarding["edited_leaf"] = changed_forwarding["changed_forwarding"]["source"].clone();
    changed_forwarding["edited"] = changed_forwarding["changed_forwarding"]["result"].clone();
    for (input, edited_path) in [
        (source.to_owned(), "app.ts"),
        (changed_installation.to_string(), "register.ts"),
        (changed_forwarding.to_string(), "configure.ts"),
    ] {
        run_lifecycle(&input, edited_path, |document, eligible| {
            let app = document
                .files
                .iter()
                .find(|row| row.path == "app.ts")
                .unwrap()
                .id;
            let at = |offset, role| {
                document
                    .occurrences
                    .iter()
                    .find(|row| {
                        row.file == app
                            && row.role == role
                            && row.source.span().start_byte() == u64::try_from(offset).unwrap()
                    })
                    .unwrap()
            };
            let hidden = at(hidden, OccurrenceRole::Reference);
            assert!(matches!(hidden.target, OccurrenceTarget::Unresolved { .. }));
            let roles = [
                (OccurrenceRole::Reference, RelationPredicate::RefersTo),
                (OccurrenceRole::Read, RelationPredicate::Reads),
            ];
            for (role, predicate) in roles {
                let actual = at(active, role);
                if eligible {
                    let definition = at(key, OccurrenceRole::Definition);
                    let OccurrenceTarget::Resolved { symbol } = definition.target else {
                        panic!("expected written subclass data Field: {definition:?}");
                    };
                    assert_eq!(
                        actual.target,
                        OccurrenceTarget::Candidates {
                            symbols: vec![symbol],
                            total_count: 1,
                            completeness: CoverageStatus::Unknown,
                        }
                    );
                    let proof = document
                        .provenance
                        .iter()
                        .find(|row| row.id == actual.provenance)
                        .unwrap();
                    assert_eq!(
                        proof.rule.as_deref(),
                        Some("typescript.reviewed-vue-option-subclass/1")
                    );
                    for expected in ["runtime.ts", "configure.ts", "register.ts"] {
                        let file = document
                            .files
                            .iter()
                            .find(|row| row.path == expected)
                            .unwrap()
                            .id;
                        assert!(
                            proof
                                .evidence_sources
                                .iter()
                                .any(|source| source.span().file() == file)
                        );
                    }
                    let relations = document
                        .relations
                        .iter()
                        .filter(|edge| edge.subject == RelationEndpoint::Occurrence(actual.id))
                        .collect::<Vec<_>>();
                    assert_eq!(relations.len(), 1);
                    assert_eq!(relations[0].predicate, predicate);
                    assert_eq!(relations[0].object, RelationEndpoint::Entity(symbol));
                } else {
                    assert!(matches!(actual.target, OccurrenceTarget::Unresolved { .. }));
                    assert!(
                        !document.relations.iter().any(|edge| {
                            edge.subject == RelationEndpoint::Occurrence(actual.id)
                        })
                    );
                }
            }
        });
    }
}

#[test]
fn computed_registration_follows_the_reviewed_subclass_and_written_key_inventory() {
    let source = include_str!("configured_computed_registration_fixture.json");
    let fixture: Fixture = serde_json::from_str(source).unwrap();
    let app = fixture
        .request
        .sources
        .iter()
        .find(|row| row.path == "app.ts")
        .unwrap();
    let use_offset = app.text.find("derived[key]").unwrap();
    let local_key = use_offset + "derived[".len();
    let register = fixture
        .request
        .sources
        .iter()
        .find(|row| row.path == "assets.ts")
        .unwrap();
    let value_start = register.text.find("function ()").unwrap();
    let value_text = "function () { return 73; }";
    let value_end = u64::try_from(value_start + value_text.len()).unwrap();
    let value_start = u64::try_from(value_start).unwrap();

    run_lifecycle(source, "app.ts", |document, eligible| {
        let file = |name| {
            document
                .files
                .iter()
                .find(|row| row.path == name)
                .unwrap()
                .id
        };
        let at = |offset, role| {
            document
                .occurrences
                .iter()
                .find(|row| {
                    row.file == file("app.ts")
                        && row.role == role
                        && row.source.span().start_byte() == u64::try_from(offset).unwrap()
                })
                .unwrap()
        };
        let invocation = at(use_offset, OccurrenceRole::CallSite);
        assert!(matches!(
            at(local_key, OccurrenceRole::Read).target,
            OccurrenceTarget::Resolved { .. }
        ));
        let edges = document
            .relations
            .iter()
            .filter(|row| row.subject == RelationEndpoint::Occurrence(invocation.id))
            .collect::<Vec<_>>();
        if eligible {
            let written = document
                .entities
                .iter()
                .find(|entity| {
                    entity.kind == EntityKind::Closure
                        && entity.evidence.source.as_ref().is_some_and(|source| {
                            let span = source.span();
                            span.file() == file("assets.ts")
                                && span.start_byte() == value_start
                                && span.end_byte() == value_end
                        })
                })
                .unwrap();
            assert_eq!(
                invocation.target,
                OccurrenceTarget::Candidates {
                    symbols: vec![written.id],
                    total_count: 1,
                    completeness: CoverageStatus::Unknown,
                }
            );
            let [edge] = edges.as_slice() else {
                panic!("one candidate relationship: {edges:?}");
            };
            assert_eq!(edge.predicate, RelationPredicate::DispatchCandidate);
            assert_eq!(edge.object, RelationEndpoint::Entity(written.id));
            let proof = document
                .provenance
                .iter()
                .find(|row| row.id == invocation.provenance)
                .unwrap();
            assert_eq!(
                proof.rule.as_deref(),
                Some("typescript.reviewed-vue-computed-registration/1")
            );
            for path in [
                "runtime.ts",
                "configure.ts",
                "register.ts",
                "assets.ts",
                "keys.ts",
            ] {
                assert!(
                    proof
                        .evidence_sources
                        .iter()
                        .any(|source| source.span().file() == file(path))
                );
            }
        } else {
            assert!(matches!(
                invocation.target,
                OccurrenceTarget::Unresolved { .. }
            ));
            assert!(edges.is_empty());
        }
    });
}
