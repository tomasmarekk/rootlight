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

const DIRECT_IMPORT: &str =
    "import Primary, { /* ✦ */ Event, type Event as LocalEvent, ordinary, } from './value';";

fn direct_fixture(statement: &str) -> (TypeScriptProgramRequest, TypeScriptProgramResult) {
    let (mut request, mut result) = fixture();
    let main = format!("/* λ🧭 */\n{statement}\n");
    let program = &mut result.programs[0];
    let mut direct = program.aliased_import_bindings.take().unwrap().remove(0);
    direct.statement = range(&main, statement, 0);
    direct.module_literal = range(&main, "'./value'", 0);
    direct.specifier = range(&main, "Event", 0);
    direct.imported = direct.specifier;
    direct.local = direct.specifier;
    direct.local_name.clone_from(&direct.imported_name);
    direct.type_only = false;
    let import = &mut program.imports[0];
    import.statement_start = direct.statement.start;
    import.statement_end = direct.statement.end;
    import.literal_start = direct.module_literal.start;
    import.literal_end = direct.module_literal.end;
    if statement == DIRECT_IMPORT {
        program.aliased_import_bindings = Some(vec![TypeScriptProgramAliasedImportBinding {
            specifier: range(&main, "type Event as LocalEvent", 0),
            imported: range(&main, "Event", direct.imported.end),
            local: range(&main, "LocalEvent", 0),
            local_name: "LocalEvent".to_owned(),
            type_only: true,
            ..direct.clone()
        }]);
    }
    request.sources[1].text = main;
    program.unaliased_augmented_import_bindings = Some(vec![direct]);
    (request, result)
}

#[test]
fn unaliased_augmentation_ingress_preserves_aliases_and_optional_absence() {
    let (request, result) = direct_fixture(DIRECT_IMPORT);
    assert_eq!(decode(&request, &result).unwrap(), result);
    let field = "unaliased_augmented_import_bindings";
    let mut legacy = result.clone();
    legacy.programs[0].unaliased_augmented_import_bindings = None;
    assert!(
        serde_json::to_value(&legacy).unwrap()["programs"][0]
            .get(field)
            .is_none()
    );
    assert_eq!(decode(&request, &legacy).unwrap(), legacy);
    let mut empty = result.clone();
    empty.programs[0].unaliased_augmented_import_bindings = Some(Vec::new());
    assert_eq!(decode(&request, &empty).unwrap(), empty);

    let mut packet = serde_json::to_value(&result).unwrap();
    packet["programs"][0][field] = serde_json::Value::Null;
    assert!(matches!(
        decode_typescript_program_result(
            &request,
            &serde_json::to_vec(&packet).unwrap(),
            &Cancellation::new()
        ),
        Err(TypeScriptProgramError::Json(_))
    ));
    let mut packet = serde_json::to_value(&result).unwrap();
    packet["programs"][0][field][0]["declarations"][0]["unchecked"] = json!(true);
    assert!(matches!(
        decode_typescript_program_result(
            &request,
            &serde_json::to_vec(&packet).unwrap(),
            &Cancellation::new()
        ),
        Err(TypeScriptProgramError::Json(_))
    ));
}

#[test]
fn unaliased_augmentation_ingress_rejects_fake_same_token_sites() {
    for statement in [
        "import { Event } from './value';",
        "import{ordinary,Event,}from'./value';",
        "import type, { Event } from './value';",
        "import /* leading */ { other as Alias, Event /* target */, type Name } from /* source */ './value'",
    ] {
        let (request, result) = direct_fixture(statement);
        assert_eq!(decode(&request, &result).unwrap(), result, "{statement}");
    }
    for statement in [
        "import type { Event } from './value';",
        "import { type Event } from './value';",
        "import { Other as Event } from './value';",
        "import { Event as Other } from './value';",
        "import { /* Event */ Other } from './value';",
        "import { EventSuffix } from './value';",
        "export { Event } from './value';",
        "import Event, { Other } from './value';",
    ] {
        let (request, result) = direct_fixture(statement);
        assert!(
            matches!(
                decode(&request, &result),
                Err(TypeScriptProgramError::Source)
            ),
            "{statement}"
        );
    }
}

#[test]
fn unaliased_augmentation_ingress_requires_complete_authentic_sources() {
    let (request, original) = direct_fixture(DIRECT_IMPORT);
    let mutators: [fn(&mut TypeScriptProgramAliasedImportBinding); 7] = [
        |row| {
            row.declarations.remove(0);
        },
        |row| {
            row.declarations.remove(1);
        },
        |row| row.declarations[0].kind = TypeScriptProgramAliasedImportDeclarationKind::Variable,
        |row| row.declarations[0].name.end += 1,
        |row| row.declarations[0].declaration.end = row.declarations[0].name.end,
        |row| row.local.end += 1,
        |row| row.local_name = "Other".to_owned(),
    ];
    for mutate in mutators {
        let mut result = original.clone();
        let rows = result.programs[0]
            .unaliased_augmented_import_bindings
            .as_mut()
            .unwrap();
        mutate(&mut rows[0]);
        assert!(decode(&request, &result).is_err());
    }
    let mut result = original.clone();
    result.programs[0]
        .source_files
        .last_mut()
        .unwrap()
        .content_hash
        .push('x');
    assert!(matches!(
        decode(&request, &result),
        Err(TypeScriptProgramError::Identity)
    ));

    let mut result = original.clone();
    let program = &mut result.programs[0];
    // Keep the same partial module trace legal for the pre-existing alias section.
    program.imports[0].lookup_end += 1;
    assert!(matches!(
        decode(&request, &result),
        Err(TypeScriptProgramError::Lookup)
    ));
    result.programs[0].unaliased_augmented_import_bindings = None;
    assert_eq!(decode(&request, &result).unwrap(), result);

    let mut result = original.clone();
    let program = &mut result.programs[0];
    let rows = program
        .unaliased_augmented_import_bindings
        .as_mut()
        .unwrap();
    rows[0].declarations = vec![rows[0].declarations[0].clone(); 65];
    assert!(matches!(
        decode(&request, &result),
        Err(TypeScriptProgramError::Limit)
    ));

    let mut result = original;
    let program = &mut result.programs[0];
    program.configuration_diagnostics = Some(vec![TypeScriptProgramDiagnostic {
        code: 1,
        category: "error".to_owned(),
        message: "invalid config".to_owned(),
    }]);
    assert!(matches!(
        decode(&request, &result),
        Err(TypeScriptProgramError::Source)
    ));
}

#[test]
fn unaliased_augmentation_ingress_shares_named_import_budget() {
    let (mut request, mut result) = direct_fixture(DIRECT_IMPORT);
    request.limits.max_output_bytes = 8 * 1024 * 1024;
    let program = &mut result.programs[0];
    assert_eq!(program.aliased_import_bindings.as_ref().unwrap().len(), 1);
    let bindings = program
        .unaliased_augmented_import_bindings
        .as_mut()
        .unwrap();
    bindings.resize(4096, bindings[0].clone());
    assert!(matches!(
        decode(&request, &result),
        Err(TypeScriptProgramError::Limit)
    ));
}

#[test]
fn unaliased_augmentation_ingress_withholds_physical_classes_without_changing_aliases() {
    use TypeScriptProgramAliasedImportDeclarationKind as Kind;
    let (mut request, mut result) = direct_fixture(DIRECT_IMPORT);
    let physical = "export interface Event { base: boolean }\nexport declare class Event {}\n";
    request.sources[2].text = physical.to_owned();
    let class = declaration(BASE, physical, "export declare class Event {}", Kind::Class);
    let program = &mut result.programs[0];
    program.aliased_import_bindings.as_mut().unwrap()[0].declarations[2] = class.clone();
    program
        .unaliased_augmented_import_bindings
        .as_mut()
        .unwrap()[0]
        .declarations[2] = class;
    assert!(matches!(
        decode(&request, &result),
        Err(TypeScriptProgramError::Source)
    ));
    result.programs[0].unaliased_augmented_import_bindings = None;
    assert_eq!(decode(&request, &result).unwrap(), result);
}
