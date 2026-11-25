//! Exercises compiler-approved Vue loop projection through the configured service.
//! The synthetic capture isolates the service's native syntax and source gates.

use super::*;
use rootlight_adapters::typescript_program::ReviewedVueCompilerEndpoint;
use rootlight_ir::ContainerRef;

const MAIN: &str = "case.ts";
const ROLES: [&str; 3] = ["entry.ts", "installer.ts", "compiler.ts"];
const ROLE_HASHES: [&str; 3] = [
    "4cefbdce761bd4314b9fefdf5c44185675162af36193f9a298f46de943933844",
    "1b3396a74f28fb3bb4de1b384a736e6743701b2bbebe23d21feeada3ae54de19",
    "ae39b3de08c9494be2ed40d6ca3ecf48e77985445f9b02ced2cfd03214471546",
];
const KEYED: &str = r#"<div v-for="item in items" :key="item.key"></div>"#;
const UNKEYED: &str = concat!(
    r#"<main><div v-if="item.active" v-for="(item, i) in items" :key="Math.PI">"#,
    r#"<span>{{item.label}}</span><p v-for="item in item.children">"#,
    "{{item.name}} {{i}}</p></div><span>{{item}}</span></main>",
);
const INVALID: &str = r#"<div v-for="(1, 2) in items">{{item}}</div>"#;
const MARKUP: &str = r#"<section id="first"><span id="second"></span><input disabled></section>"#;

struct VueCapture {
    template: TypeScriptProgramRequest,
    approval: bool,
    calls: AtomicUsize,
}

impl VueCapture {
    fn new(approval: bool) -> Self {
        Self {
            template: serde_json::from_value(json!({
                "schema":"rootlight.typescript_program_request/1",
                "request_id":"vue-loop-projection",
                "compiler":{"version":"4.9.5","bundle_digest":"ab".repeat(32)},
                "profiles":[{"id":"root","config_path":"tsconfig.json",
                    "options_overrides":{"noEmit":true,"noLib":true}}],
                "sources":[],"libraries":[],
                "limits":{"max_lookups":128,"max_output_bytes":65536,
                    "max_program_files":16,"max_programs":1}
            }))
            .unwrap(),
            approval,
            calls: AtomicUsize::new(0),
        }
    }
}

impl FirstSliceTypeScriptProgramProvider for VueCapture {
    fn identity(&self) -> ContentHash {
        content_hash(if self.approval { b"reviewed" } else { b"stock" })
    }

    fn request_template(&self) -> &TypeScriptProgramRequest {
        &self.template
    }

    fn capture(
        &self,
        _: &TypeScriptProgramRequest,
        _: &Cancellation,
    ) -> Result<Vec<u8>, FirstSliceTypeScriptProgramError> {
        unreachable!("the service supplies the physical source frame")
    }

    fn capture_with_execution_provenance(
        &self,
        request: &TypeScriptProgramRequest,
        repository: RepositoryId,
        generation: GenerationId,
        sources: &[GenerationBoundSnapshot<'_>],
        cancellation: &Cancellation,
    ) -> Result<TypeScriptProgramCaptureResponse, FirstSliceTypeScriptProgramError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let physical = |name| {
            sources
                .iter()
                .find(|row| row.path().as_str() == name)
                .unwrap()
        };
        let virtual_path = |name: &str| format!("/__rootlight_project__/{name}");
        let source = |name| request.sources.iter().find(|row| row.path == name).unwrap();
        let member_files = request
            .sources
            .iter()
            .filter(|row| row.path.ends_with(".ts"))
            .collect::<Vec<_>>();
        let members = member_files
            .iter()
            .map(|row| {
                json!({
                    "path":virtual_path(&row.path),"origin":"project",
                    "file_id":row.file_id,"content_hash":row.content_hash
                })
            })
            .collect::<Vec<_>>();
        let reads = std::iter::once(source("tsconfig.json"))
            .chain(member_files.iter().copied())
            .map(|row| {
                json!({"operation":"read_file","path":virtual_path(&row.path),
                "outcome":"present","content_hash":row.content_hash})
            })
            .collect::<Vec<_>>();
        let end = reads.len();
        let main = &source(MAIN).text;
        let construction = main.find("new Vue").unwrap();
        let literal_start = main.find("'<").unwrap();
        let literal_end = main.rfind(">'").unwrap() + 2;
        let name = |role| {
            json!({
                "path":virtual_path(role),"span":interval(&source(role).text,"anchor")
            })
        };
        let mut program = json!({
            "id":request.profiles[0].id,"config_path":request.profiles[0].config_path,
            "effective_options":request.profiles[0].options_overrides,
            "root_files":member_files.iter().map(|row| virtual_path(&row.path)).collect::<Vec<_>>(),
            "source_files":members,"imports":[],"diagnostics":[],
            "lookup_start":0,"lookup_end":end,
            "configuration_lookup_end":1,"configuration_diagnostics":[]
        });
        if self.approval {
            program["vue_template_witnesses"] = json!([{
                "source":virtual_path(MAIN),
                "construction":{"start":construction,"end":main.rfind(')').unwrap()+1},
                "callee":interval(main, "Vue"),
                "property":interval(main,"template"),
                "literal":{"start":literal_start,"end":literal_end},
                "interior":{"start":literal_start+1,"end":literal_end-1},
                "entry":name(ROLES[0]),"runtime_installer":name(ROLES[1]),"compiler":name(ROLES[2])
            }]);
        }
        let bytes = serde_json::to_vec(&json!({
            "schema":"rootlight.typescript_program_result/1",
            "request_id":request.request_id,"scope":"compiler_program_only",
            "compiler_version":request.compiler.version,"bundle_digest":request.bundle_digest(),
            "lookups":reads,"programs":[program]
        }))
        .unwrap();
        decode_typescript_program_result(request, &bytes, cancellation).unwrap();
        if self.approval {
            let endpoints = std::array::from_fn(|index| ReviewedVueCompilerEndpoint {
                virtual_path: virtual_path(ROLES[index]),
                source: physical(ROLES[index]).source_ref().clone(),
                sha256: *bundle_digest(ROLE_HASHES[index]).unwrap().as_bytes(),
            });
            let context = ReviewedVueCompilerContext {
                repository,
                generation,
                executor: self.identity(),
                bundle: bundle_digest(request.bundle_digest()).unwrap(),
            };
            Ok(TypeScriptProgramCaptureResponse::reviewed_vue(
                bytes,
                context,
                endpoints,
                cancellation,
            )
            .unwrap())
        } else {
            Ok(TypeScriptProgramCaptureResponse::stock(bytes))
        }
    }
}

fn interval(text: &str, part: &str) -> serde_json::Value {
    let start = text.find(part).unwrap();
    json!({"start":start,"end":start+part.len()})
}

fn source(body: &str) -> String {
    format!("// λ😀\nexport const vm = new Vue({{ template: '{body}' }});\n")
}

fn source_fixture() -> TempDir {
    let root = temporary();
    fs::write(root.path().join("tsconfig.json"), "{}\n").unwrap();
    for (index, role) in ROLES.into_iter().enumerate() {
        fs::write(
            root.path().join(role),
            format!("export const anchor = {index};\n"),
        )
        .unwrap();
    }
    root
}

/// Confirms the physical pair and the graph edge it resolves through.
pub(super) fn check_loop(document: &NormalizedIrDocument, alias: usize, receiver: usize) {
    let rows = document
        .occurrences
        .iter()
        .filter(|row| {
            matches!(
                row.syntax_kind.as_str(),
                "vue.v_for_alias.definition" | "vue.v_for_key_receiver.reference"
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        rows.len(),
        2,
        "expected one alias definition and its key receiver"
    );
    let definition = rows
        .iter()
        .find(|row| row.role == OccurrenceRole::Definition)
        .unwrap();
    let reference = rows
        .iter()
        .find(|row| row.role == OccurrenceRole::Reference)
        .unwrap();
    let occurrence_bytes = |site: &OccurrenceRecord| {
        let span = site.source.span();
        (
            usize::try_from(span.start_byte()).unwrap(),
            usize::try_from(span.end_byte()).unwrap(),
        )
    };
    assert_eq!(occurrence_bytes(definition), (alias, alias + 4));
    assert_eq!(occurrence_bytes(reference), (receiver, receiver + 4));
    let Some(symbol) = definition.enclosing else {
        panic!("expected the source-backed alias identity");
    };
    assert_eq!(definition.target, OccurrenceTarget::Resolved { symbol });
    assert_eq!(reference.target, OccurrenceTarget::Resolved { symbol });
    assert_eq!(
        definition.evidence.source.as_ref(),
        Some(&definition.source)
    );
    assert_eq!(reference.evidence.source.as_ref(), Some(&reference.source));
    let alias_entity = document
        .entities
        .iter()
        .find(|row| row.id == symbol)
        .unwrap();
    assert_eq!(alias_entity.canonical_name, "item");
    assert_eq!(
        alias_entity.container,
        reference.enclosing.map(ContainerRef::Entity)
    );
    let targets = document
        .relations
        .iter()
        .filter(|row| {
            row.subject == RelationEndpoint::Occurrence(reference.id)
                && row.predicate == RelationPredicate::RefersTo
        })
        .map(|row| row.object)
        .collect::<Vec<_>>();
    assert_eq!(targets, [RelationEndpoint::Entity(symbol)]);
}

fn check_nested_bindings(document: &NormalizedIrDocument, raw: &str) {
    let facts = document
        .occurrences
        .iter()
        .filter(|row| row.syntax_kind.starts_with("vue.v_for_"))
        .collect::<Vec<_>>();
    assert_eq!(facts.len(), 8);
    let fact = |part: &str, skip: usize, token: &str, syntax: &str| {
        let start = raw.find(part).unwrap() + skip;
        let end = start + token.len();
        let start_byte = u64::try_from(start).unwrap();
        let row = *facts
            .iter()
            .find(|row| row.source.span().start_byte() == start_byte)
            .unwrap();
        assert_eq!(row.syntax_kind, syntax);
        assert_eq!(row.source.span().end_byte(), u64::try_from(end).unwrap());
        assert_eq!(&raw[start..end], token);
        row
    };
    let outer = fact("(item, i)", 1, "item", "vue.v_for_alias.definition");
    let index = fact("(item, i)", 7, "i", "vue.v_for_alias.definition");
    let inner = fact(
        "item in item.children",
        0,
        "item",
        "vue.v_for_alias.definition",
    );
    for (part, skip, token, syntax, definition) in [
        (
            "item.active",
            0,
            "item",
            "vue.v_for_condition.reference",
            outer,
        ),
        (
            "item.label",
            0,
            "item",
            "vue.v_for_interpolation.reference",
            outer,
        ),
        (
            "item.children",
            0,
            "item",
            "vue.v_for_collection.reference",
            outer,
        ),
        (
            "item.name",
            0,
            "item",
            "vue.v_for_interpolation.reference",
            inner,
        ),
        ("{{i}}", 2, "i", "vue.v_for_interpolation.reference", index),
    ] {
        let row = fact(part, skip, token, syntax);
        let symbol = definition.enclosing.unwrap();
        assert_eq!(row.target, OccurrenceTarget::Resolved { symbol });
        let links = document.relations.iter().filter(|link| {
            link.subject == RelationEndpoint::Occurrence(row.id)
                && link.predicate == RelationPredicate::RefersTo
                && link.evidence.source.as_ref() == Some(&row.source)
        });
        assert_eq!(
            links.map(|link| link.object).collect::<Vec<_>>(),
            [RelationEndpoint::Entity(symbol)]
        );
    }
    let entity = |id| document.entities.iter().find(|row| row.id == id).unwrap();
    let loop_of = |definition: &OccurrenceRecord| entity(definition.enclosing.unwrap()).container;
    let Some(ContainerRef::Entity(inner_loop)) = loop_of(inner) else {
        panic!("expected the nested loop owner");
    };
    assert_eq!(entity(inner_loop).container, loop_of(outer));
}

fn check_template_markup(document: &NormalizedIrDocument, raw: &str) {
    let mut definitions = document
        .occurrences
        .iter()
        .filter(|row| row.syntax_kind.starts_with("vue.template_"))
        .collect::<Vec<_>>();
    definitions.sort_by_key(|row| row.source.span().start_byte());
    assert_eq!(definitions.len(), 6);
    let mut symbols = Vec::new();
    for (row, (anchor, name, kind, owner)) in definitions.into_iter().zip([
        ("section id", "section", EntityKind::MarkupElement, None),
        ("id=\"first\"", "id", EntityKind::MarkupAttribute, Some(0)),
        ("span id", "span", EntityKind::MarkupElement, Some(0)),
        ("id=\"second\"", "id", EntityKind::MarkupAttribute, Some(2)),
        (
            "input disabled",
            "input",
            EntityKind::MarkupElement,
            Some(0),
        ),
        ("disabled", "disabled", EntityKind::MarkupAttribute, Some(4)),
    ]) {
        let lo = raw.find(anchor).unwrap();
        assert_eq!(row.source.span().start_byte(), lo as u64);
        assert_eq!(row.source.span().end_byte(), (lo + name.len()) as u64);
        let OccurrenceTarget::Resolved { symbol } = row.target else {
            panic!("expected a live markup identity");
        };
        assert_eq!(row.role, OccurrenceRole::Definition);
        let entity = document
            .entities
            .iter()
            .find(|entity| entity.id == symbol)
            .unwrap();
        assert_eq!(entity.kind, kind);
        assert_eq!(entity.canonical_name, name);
        if let Some(index) = owner {
            let parent = symbols[index];
            assert_eq!(entity.container, Some(ContainerRef::Entity(parent)));
            for predicate in [RelationPredicate::Contains, RelationPredicate::Declares] {
                assert!(document.relations.iter().any(|relation| {
                    relation.subject == RelationEndpoint::Entity(parent)
                        && relation.predicate == predicate
                        && relation.object == RelationEndpoint::Entity(symbol)
                }));
            }
        }
        symbols.push(symbol);
    }
}

#[test]
fn reviewed_vue_loop_binds_physical_aliases_after_edit_and_restore() {
    let run = |approval, bodies: &[&str]| {
        let root = source_fixture();
        let cancellation = Cancellation::new();
        let mut service = FirstSliceService::new(3).unwrap();
        let capture = Arc::new(VueCapture::new(approval));
        service
            .configure_typescript_program_provider(Some(capture.clone()), &cancellation)
            .unwrap();
        for &body in bodies {
            let raw = source(body);
            fs::write(root.path().join(MAIN), &raw).unwrap();
            let receipt = service
                .index_repository(root.path(), &cancellation)
                .unwrap_or_else(|error| {
                    panic!("Vue fixture {body:?}, approval={approval}: {error:?}")
                });
            let snapshot = service
                .loaded_generation_snapshot(receipt.generation)
                .unwrap();
            let document = snapshot.document();
            assert!(
                !packets(document).is_empty(),
                "fixture must retain a typed capture"
            );
            if approval && body == KEYED {
                check_loop(
                    document,
                    raw.find("item in items").unwrap(),
                    raw.find("item.key").unwrap(),
                );
            } else if approval && body == UNKEYED {
                check_nested_bindings(document, &raw);
            } else if approval && body == MARKUP {
                check_template_markup(document, &raw);
            } else {
                assert!(
                    !document
                        .occurrences
                        .iter()
                        .any(|row| row.syntax_kind.starts_with("vue.v_for_"))
                );
                if !approval {
                    assert!(
                        !document
                            .occurrences
                            .iter()
                            .any(|row| row.syntax_kind.starts_with("vue.template_"))
                    );
                }
            }
        }
        assert!(capture.calls.load(Ordering::SeqCst) > 0);
    };
    run(false, &[KEYED, UNKEYED, MARKUP]);
    run(true, &[KEYED, UNKEYED, INVALID, MARKUP, KEYED]);
}
