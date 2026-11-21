//! Configured alias packets require the same physical module and declaration
//! witnesses that the independently measured compiler actually emitted.

use super::*;

const IMPORTER: &str = "/__rootlight_project__/src/main.ts";
const BASE: &str = "/__rootlight_project__/src/value.ts";
const AUGMENTATION: &str = "/__rootlight_project__/src/augmentation.ts";
const IMPORT: &str = "import { type Event /* before */ as /* after */ LocalEvent } from './value';";
const USE: &str =
    "/* λ🧭 */\nimport { type Event /* before */ as /* after */ LocalEvent } from './value';\n";
const BODY: &str = "export interface Event { base: boolean }\nexport declare const Event: Event;\n";
const AUGMENTED: &str =
    "import './value';\ndeclare module './value' { interface Event { extra: string } }\n";

fn range(body: &str, token: &str, from: usize) -> TypeScriptProgramRange {
    let start = from + body[from..].find(token).unwrap();
    TypeScriptProgramRange {
        start,
        end: start + token.len(),
    }
}

fn declaration(
    path: &str,
    body: &str,
    full: &str,
    kind: TypeScriptProgramAliasedImportDeclarationKind,
) -> TypeScriptProgramAliasedImportDeclaration {
    let declaration = range(body, full, 0);
    TypeScriptProgramAliasedImportDeclaration {
        path: path.to_owned(),
        kind,
        declaration,
        name: range(body, "Event", declaration.start),
    }
}

fn fixture() -> (TypeScriptProgramRequest, TypeScriptProgramResult) {
    use TypeScriptProgramAliasedImportDeclarationKind as Kind;
    use TypeScriptProgramLookupOperation as Operation;
    use TypeScriptProgramLookupOutcome as Outcome;

    let (mut request, mut result) = super::fixture();
    request.sources[1].text = USE.to_owned();
    request.sources[2].text = BODY.to_owned();
    request.sources.push(TypeScriptProgramSource {
        path: "src/augmentation.ts".to_owned(),
        text: AUGMENTED.to_owned(),
        file_id: "file-augmentation".to_owned(),
        content_hash: "b3_physical_augmentation".to_owned(),
    });
    let mut base_read = result.lookups[2].clone();
    base_read.operation = Operation::ReadFile;
    let mut augmentation_read = base_read.clone();
    augmentation_read.path = AUGMENTATION.to_owned();
    augmentation_read.content_hash = Some("b3_physical_augmentation".to_owned());
    result.lookups.extend([base_read, augmentation_read]);
    assert_eq!(result.lookups[2].outcome, Outcome::Present);
    let program = &mut result.programs[0];
    program.lookup_end = result.lookups.len();
    program.configuration_lookup_end = Some(1);
    program.configuration_diagnostics = Some(Vec::new());
    program.source_files.push(TypeScriptProgramMember {
        path: AUGMENTATION.to_owned(),
        origin: TypeScriptProgramOrigin::Project,
        file_id: Some("file-augmentation".to_owned()),
        content_hash: "b3_physical_augmentation".to_owned(),
        sha256: None,
    });
    let statement = range(USE, IMPORT, 0);
    let module_literal = range(USE, "'./value'", 0);
    let import = &mut program.imports[0];
    import.statement_start = statement.start;
    import.statement_end = statement.end;
    import.literal_start = module_literal.start;
    import.literal_end = module_literal.end;
    import.compiler_import = Some(true);
    import.side_effect_only = Some(false);
    import.lookup_end = 3;
    import
        .symbol_declaration_files
        .push(AUGMENTATION.to_owned());
    program.aliased_import_bindings = Some(vec![TypeScriptProgramAliasedImportBinding {
        importer: IMPORTER.to_owned(),
        statement,
        module_literal,
        specifier: range(USE, "type Event /* before */ as /* after */ LocalEvent", 0),
        imported: range(USE, "Event", 0),
        local: range(USE, "LocalEvent", 0),
        imported_name: "Event".to_owned(),
        local_name: "LocalEvent".to_owned(),
        module: "./value".to_owned(),
        physical_module: BASE.to_owned(),
        type_only: true,
        declarations: vec![
            declaration(
                AUGMENTATION,
                AUGMENTED,
                "interface Event { extra: string }",
                Kind::Interface,
            ),
            declaration(
                BASE,
                BODY,
                "export interface Event { base: boolean }",
                Kind::Interface,
            ),
            declaration(BASE, BODY, "Event: Event", Kind::Variable),
        ],
    }]);
    (request, result)
}

#[test]
fn aliased_import_ingress_preserves_typed_set_and_legacy_absence() {
    let (request, result) = fixture();
    assert_eq!(decode(&request, &result).unwrap(), result);
    let field = "aliased_import_bindings";
    let mut packet = serde_json::to_value(&result).unwrap();
    let mut legacy = result.clone();
    legacy.programs[0].aliased_import_bindings = None;
    let old = serde_json::to_value(&legacy).unwrap();
    assert!(old["programs"][0].get(field).is_none());
    assert_eq!(decode(&request, &legacy).unwrap(), legacy);
    packet["programs"][0][field] = serde_json::Value::Null;
    assert!(
        decode_typescript_program_result(
            &request,
            &serde_json::to_vec(&packet).unwrap(),
            &Cancellation::new()
        )
        .is_err()
    );
    let mut packet = serde_json::to_value(&result).unwrap();
    packet["programs"][0][field][0]["declarations"][0]["unchecked"] = json!(true);
    assert!(
        decode_typescript_program_result(
            &request,
            &serde_json::to_vec(&packet).unwrap(),
            &Cancellation::new()
        )
        .is_err()
    );
}

#[test]
fn aliased_import_ingress_rejects_mutated_source_and_declarations() {
    let (request, original) = fixture();
    let mutators: [fn(&mut TypeScriptProgramAliasedImportBinding); 11] = [
        |row| row.imported.start = 4,
        |row| row.local.end += 1,
        |row| row.type_only = false,
        |row| row.module = "./another".to_owned(),
        |row| row.physical_module = AUGMENTATION.to_owned(),
        |row| row.declarations.reverse(),
        |row| row.declarations.insert(1, row.declarations[0].clone()),
        |row| row.declarations.truncate(1),
        |row| row.declarations[0].path = "/__rootlight_project__/src/excluded.ts".to_owned(),
        |row| row.declarations[0].kind = TypeScriptProgramAliasedImportDeclarationKind::Class,
        |row| row.declarations[0].name.end += 1,
    ];
    for mutate in mutators {
        let mut result = original.clone();
        let rows = result.programs[0].aliased_import_bindings.as_mut().unwrap();
        mutate(&mut rows[0]);
        assert!(decode(&request, &result).is_err());
    }
    let mut result = original.clone();
    let rows = result.programs[0].aliased_import_bindings.as_mut().unwrap();
    rows.push(rows[0].clone());
    assert!(decode(&request, &result).is_err());
}

#[test]
fn aliased_import_ingress_requires_program_membership_module_and_host_reads() {
    let (request, original) = fixture();
    let mutators: [fn(&mut TypeScriptProgramResult); 5] = [
        |result| {
            result.programs[0].source_files.pop();
        },
        |result| {
            result.programs[0].imports[0].symbol_declaration_files.pop();
        },
        |result| {
            result.programs[0].imports[0].lookup_start = result.programs[0].imports[0].lookup_end
        },
        |result| result.lookups[5].operation = TypeScriptProgramLookupOperation::FileExists,
        |result| result.programs[0].configuration_lookup_end = None,
    ];
    for mutate in mutators {
        let mut result = original.clone();
        mutate(&mut result);
        assert!(decode(&request, &result).is_err());
    }
}

#[test]
fn aliased_import_ingress_orders_importers_and_declarations_by_utf16() {
    let (mut request, mut result) = fixture();
    let program = &mut result.programs[0];
    let import = program.imports[0].clone();
    let selected = result.lookups[import.lookup_start].clone();
    let rows = program.aliased_import_bindings.as_mut().unwrap();
    let binding = rows[0].clone();
    let mut augmented = Vec::new();
    for (index, marker) in ["\u{10000}", "\u{e000}"].into_iter().enumerate() {
        let mut append_source = |suffix, text: &str| {
            let relative = format!("src/{marker}-{suffix}.ts");
            let path = format!("/__rootlight_project__/{relative}");
            let file_id = format!("file-utf16-{index}-{suffix}");
            let content_hash = format!("b3_utf16_{index}_{suffix}");
            request.sources.push(TypeScriptProgramSource {
                path: relative,
                text: text.to_owned(),
                file_id: file_id.clone(),
                content_hash: content_hash.clone(),
            });
            program.source_files.push(TypeScriptProgramMember {
                path: path.clone(),
                origin: TypeScriptProgramOrigin::Project,
                file_id: Some(file_id),
                content_hash: content_hash.clone(),
                sha256: None,
            });
            result.lookups.push(TypeScriptProgramLookup {
                operation: TypeScriptProgramLookupOperation::ReadFile,
                path: path.clone(),
                outcome: TypeScriptProgramLookupOutcome::Present,
                content_hash: Some(content_hash),
                origin: None,
                context_digest: None,
                sha256: None,
            });
            path
        };
        let importer = append_source("importer", USE);
        let path = append_source("augmentation", AUGMENTED);
        augmented.push(TypeScriptProgramAliasedImportDeclaration {
            path,
            ..binding.declarations[0].clone()
        });
        let lookup_start = result.lookups.len();
        result.lookups.push(selected.clone());
        program.imports.push(TypeScriptProgramImport {
            importer: importer.clone(),
            lookup_start,
            lookup_end: result.lookups.len(),
            ..import.clone()
        });
        rows.push(TypeScriptProgramAliasedImportBinding {
            importer,
            ..binding.clone()
        });
    }
    program.lookup_end = result.lookups.len();
    for import in &mut program.imports {
        import
            .symbol_declaration_files
            .extend(augmented.iter().map(|row| row.path.clone()));
    }
    for row in rows.iter_mut() {
        row.declarations.extend(augmented.iter().cloned());
    }
    assert_eq!(decode(&request, &result).unwrap(), result);

    let mut reversed_importers = result.clone();
    reversed_importers.programs[0]
        .aliased_import_bindings
        .as_mut()
        .unwrap()
        .swap(1, 2);
    assert!(decode(&request, &reversed_importers).is_err());
    let rows = result.programs[0].aliased_import_bindings.as_mut().unwrap();
    rows[0].declarations.swap(3, 4);
    assert!(decode(&request, &result).is_err());
}
