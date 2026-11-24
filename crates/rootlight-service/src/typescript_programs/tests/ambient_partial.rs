//! Exercises mixed Program admission through the ordinary service and resolver.
//! The packet mirrors the compiler's independent symbol and physical-path rows.

use super::*;
use rootlight_ir::CoverageStatus;

const MAIN: &str = "import chosen from 'fixture';\nexport const value = chosen('value');\n";
const AMBIENT: &str =
    "declare module 'fixture' { export default function chosen(value: string): string; }\n";
const RULE: &str = "typescript-compiler-ambient-import-v1.partial-programs";

struct Provider {
    template: TypeScriptProgramRequest,
    positives: usize,
    deny_last: bool,
}

impl Provider {
    fn new(positives: usize, programs: usize, deny_last: bool) -> Self {
        let mut template = MockProvider::new(Mode::Capture, b"ambient-partial-fixture").template;
        template.profiles.clear();
        for index in 0..programs {
            template.profiles.push(serde_json::from_value(json!({
                "id": format!("profile-{index}"), "config_path": format!("tsconfig-{index}.json"),
                "options_overrides": {"noEmit": true, "noLib": true},
            })).unwrap());
        }
        template.limits.max_programs = programs;
        Self {
            template,
            positives,
            deny_last,
        }
    }
}

impl FirstSliceTypeScriptProgramProvider for Provider {
    fn identity(&self) -> ContentHash {
        content_hash(b"ambient-partial-fixture")
    }

    fn request_template(&self) -> &TypeScriptProgramRequest {
        &self.template
    }

    fn capture(
        &self,
        request: &TypeScriptProgramRequest,
        cancellation: &Cancellation,
    ) -> Result<Vec<u8>, FirstSliceTypeScriptProgramError> {
        cancellation.check()?;
        let source = |path: &str| {
            request
                .sources
                .iter()
                .find(|item| item.path == path)
                .unwrap()
        };
        let path = |name: &str| format!("/__rootlight_project__/{name}");
        let read = |name: &str| {
            json!({"operation": "read_file", "path": path(name),
            "outcome": "present", "content_hash": source(name).content_hash})
        };
        let member = |name: &str| {
            json!({"path": path(name), "origin": "project", "file_id": source(name).file_id,
            "content_hash": source(name).content_hash})
        };
        let mut lookups = Vec::new();
        let mut profiles = Vec::new();
        for (index, profile) in request.profiles.iter().enumerate() {
            let start = lookups.len();
            lookups.push(read(&profile.config_path));
            lookups.push(read("main.ts"));
            let mut members = vec![member("main.ts")];
            let mut roots = vec![path("main.ts")];
            let mut declarations = Vec::new();
            if index < self.positives {
                lookups.push(read("ambient.d.ts"));
                members.push(member("ambient.d.ts"));
                roots.push(path("ambient.d.ts"));
                declarations.push(path("ambient.d.ts"));
            }
            let import_start = lookups.len();
            lookups.push(
                json!({"operation":"file_exists", "path":path("fixture.d.ts"),
                "outcome":"known_absent"}),
            );
            if self.deny_last && index + 1 == request.profiles.len() {
                lookups.push(json!({"operation":"directory_exists", "path":"/node_modules", "outcome":"not_admitted"}));
            }
            profiles.push(json!({"id":profile.id, "config_path":profile.config_path,
                "effective_options":profile.options_overrides, "root_files":roots, "source_files":members,
                "diagnostics":[], "configuration_diagnostics":[], "configuration_lookup_end":start + 1,
                "lookup_start":start, "lookup_end":lookups.len(),
                "imports":[{"importer":path("main.ts"), "statement_start":0,
                    "statement_end":MAIN.find(';').unwrap()+1, "literal_start":MAIN.find("'fixture'").unwrap(),
                    "literal_end":MAIN.find(';').unwrap(), "literal":"fixture", "compiler_import":true,
                    "side_effect_only":false, "symbol_declaration_files":declarations,
                    "lookup_start":import_start, "lookup_end":lookups.len()}]}));
        }
        let response =
            serde_json::to_vec(&json!({"schema":"rootlight.typescript_program_result/1",
            "request_id":request.request_id, "compiler_version":request.compiler.version,
            "bundle_digest":request.compiler.bundle_digest, "scope":"compiler_program_only",
            "programs":profiles, "lookups":lookups}))
            .unwrap();
        decode_typescript_program_result(request, &response, cancellation).unwrap();
        Ok(response)
    }
}

#[test]
fn mixed_ambient_programs_keep_only_a_source_shell_candidate_or_an_unresolved_rule() {
    for (selected, programs, allowed) in [(2, 4, true), (1, 2, true), (1, 2, false), (2, 2, true)] {
        let directory = temporary();
        let root = directory.path();
        fs::write(root.join("main.ts"), MAIN).unwrap();
        fs::write(root.join("ambient.d.ts"), AMBIENT).unwrap();
        for ordinal in 0..programs {
            let files = if ordinal < selected {
                vec!["main.ts", "ambient.d.ts"]
            } else {
                vec!["main.ts"]
            };
            fs::write(
                root.join(format!("tsconfig-{ordinal}.json")),
                json!({"files": files}).to_string(),
            )
            .unwrap();
        }
        let cancellation = Cancellation::new();
        let mut service = FirstSliceService::new(4).unwrap();
        service
            .configure_typescript_program_provider(
                Some(Arc::new(Provider::new(selected, programs, !allowed))),
                &cancellation,
            )
            .unwrap();
        let indexed = service.index_repository(root, &cancellation).unwrap();
        let snapshot = service
            .loaded_generation_snapshot(indexed.generation)
            .unwrap();
        let document = snapshot.document();
        let site = document
            .occurrences
            .iter()
            .find(|row| {
                row.role == OccurrenceRole::ImportUse
                    && row.syntax_kind == "typescript.native_import.import"
            })
            .unwrap();
        let source = &site.source;
        let producer = document
            .provenance
            .iter()
            .find(|p| p.id == site.provenance)
            .unwrap();
        let shell = document
            .entities
            .iter()
            .find(|entity| {
                entity.kind == rootlight_ir::EntityKind::Module
                    && entity.canonical_name == "fixture"
            })
            .unwrap();
        if allowed && selected < programs {
            assert_eq!(
                site.target,
                OccurrenceTarget::Candidates {
                    symbols: vec![shell.id],
                    total_count: 1,
                    completeness: CoverageStatus::Unknown
                }
            );
            assert_eq!(producer.rule.as_deref(), Some(RULE));
        } else {
            assert!(matches!(site.target, OccurrenceTarget::Unresolved { .. }));
            assert_ne!(producer.rule.as_deref(), Some(RULE));
        }
        assert!(
            document
                .skipped_regions
                .iter()
                .any(|gap| gap.source == *source && gap.detail == "unresolved-import-target")
        );
        assert!(
            document
                .occurrences
                .iter()
                .any(|row| row.role == OccurrenceRole::Definition
                    && row.source.span().start_byte() == 7
                    && row.source.span().file() == site.file)
        );
        assert!(!document.relations.iter().any(|edge| matches!(
            edge.predicate,
            RelationPredicate::Imports | RelationPredicate::RefersTo | RelationPredicate::Calls
        ) && (edge.subject
            == RelationEndpoint::Occurrence(site.id)
            || edge.object == RelationEndpoint::Entity(shell.id))));
        drop(snapshot);
        assert_eq!(
            service
                .index_repository(root, &cancellation)
                .unwrap()
                .generation,
            indexed.generation
        );

        if allowed && selected < programs {
            fs::write(
                root.join("ambient.d.ts"),
                AMBIENT.replace("'fixture'", "'fixture*'"),
            )
            .unwrap();
            let edited = service.index_repository(root, &cancellation).unwrap();
            let current = service
                .loaded_generation_snapshot(edited.generation)
                .unwrap();
            let document = current.document();
            let use_ = document
                .occurrences
                .iter()
                .find(|row| {
                    row.role == OccurrenceRole::ImportUse
                        && row.syntax_kind == "typescript.native_import.import"
                })
                .unwrap();
            assert!(matches!(use_.target, OccurrenceTarget::Unresolved { .. }));
            assert!(
                document
                    .provenance
                    .iter()
                    .any(|p| p.id == use_.provenance && p.rule.as_deref() == Some(RULE))
            );
        }
    }
}
