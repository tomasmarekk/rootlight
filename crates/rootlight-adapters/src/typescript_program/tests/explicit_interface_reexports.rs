//! Verify exact selected-name transport, route custody, and cross-Program agreement.

use super::*;

const FIELD: &str = "explicit_named_interface_reexports";
const MAIN: &str = "/__rootlight_project__/src/main.ts";
const BARREL: &str = "/__rootlight_project__/src/value.ts";
const LEAF: &str = "/__rootlight_project__/src/leaf.d.ts";

fn range(text: &str, needle: &str) -> TypeScriptProgramRange {
    let start = text.find(needle).unwrap();
    TypeScriptProgramRange {
        start,
        end: start + needle.len(),
    }
}

fn exact_fixture(
    consumer: &str,
    public: &str,
    reexport: &str,
    remote: &str,
    leaf: &str,
) -> (TypeScriptProgramRequest, TypeScriptProgramResult) {
    let (mut request, mut result) = fixture();
    let source = format!("/*🌐*/ {consumer}\nexport type Use = {public};");
    let barrel = format!("export * from './an-unrelated-module';\n{reexport}\n");
    request.sources[1].text.clone_from(&source);
    request.sources[2].text.clone_from(&barrel);
    request.sources.push(TypeScriptProgramSource {
        path: "src/leaf.d.ts".to_owned(),
        text: leaf.to_owned(),
        file_id: "file-leaf".to_owned(),
        content_hash: "b3_physical_leaf".to_owned(),
    });
    let statement = range(&source, consumer);
    let literal = range(&source, "'./value'");
    let program = &mut result.programs[0];
    let first = &mut program.imports[0];
    first.statement_start = statement.start;
    first.statement_end = statement.end;
    first.literal_start = literal.start;
    first.literal_end = literal.end;
    first.compiler_import = Some(true);
    first.side_effect_only = Some(false);
    result.lookups[3] = TypeScriptProgramLookup {
        operation: TypeScriptProgramLookupOperation::ReadFile,
        ..result.lookups[2].clone()
    };
    let leaf_read = TypeScriptProgramLookup {
        path: LEAF.to_owned(),
        content_hash: Some("b3_physical_leaf".to_owned()),
        ..result.lookups[3].clone()
    };
    result.lookups.push(leaf_read.clone());
    program.lookup_end = result.lookups.len();
    program.configuration_lookup_end = Some(1);
    program.configuration_diagnostics = Some(Vec::new());
    program.source_files.push(TypeScriptProgramMember {
        path: LEAF.to_owned(),
        origin: TypeScriptProgramOrigin::Project,
        file_id: Some("file-leaf".to_owned()),
        content_hash: leaf_read.content_hash.unwrap(),
        sha256: None,
    });
    let export_statement = range(&barrel, reexport);
    let export_literal = range(&barrel, "'./leaf'");
    program.imports.push(TypeScriptProgramImport {
        importer: BARREL.to_owned(),
        statement_start: export_statement.start,
        statement_end: export_statement.end,
        literal_start: export_literal.start,
        literal_end: export_literal.end,
        literal: "./leaf".to_owned(),
        target: Some(LEAF.to_owned()),
        compiler_import: Some(true),
        side_effect_only: Some(false),
        symbol_declaration_files: vec![LEAF.to_owned()],
        lookup_start: 4,
        lookup_end: 5,
    });
    program.explicit_named_interface_reexports =
        Some(vec![TypeScriptProgramExplicitNamedInterfaceReexport {
            source: MAIN.to_owned(),
            import: TypeScriptProgramExplicitInterfaceImport {
                statement,
                module_literal: literal,
                name: range(&source, public),
            },
            barrel: TypeScriptProgramExplicitInterfaceReexport {
                path: BARREL.to_owned(),
                statement: export_statement,
                module_literal: export_literal,
                public: range(&barrel, public),
                remote: range(&barrel, remote),
            },
            target: TypeScriptProgramExplicitInterfaceTarget {
                path: LEAF.to_owned(),
                declaration: range(leaf, leaf),
                name: range(leaf, remote),
            },
        }]);
    (request, result)
}

fn named() -> (TypeScriptProgramRequest, TypeScriptProgramResult) {
    exact_fixture(
        "import { Chosen, type Unrelated } from './value';",
        "Chosen",
        "export { /* rename */ Terminal as Chosen } from './leaf';",
        "Terminal",
        "export interface Terminal<T extends { nested: true }> { value: T }",
    )
}

fn row(
    result: &mut TypeScriptProgramResult,
) -> &mut TypeScriptProgramExplicitNamedInterfaceReexport {
    &mut result.programs[0]
        .explicit_named_interface_reexports
        .as_mut()
        .unwrap()[0]
}

#[test]
fn explicit_interface_wire_preserves_prior_results_and_typed_fields() {
    let (request, mut result) = named();
    assert_eq!(decode(&request, &result).unwrap(), result);
    let plain = exact_fixture(
        "import{Chosen}from './value'",
        "Chosen",
        "export{Chosen}from './leaf'",
        "Chosen",
        "export interface Chosen /* valid trivia */ extends Parent { value: true }",
    );
    assert_eq!(decode(&plain.0, &plain.1).unwrap(), plain.1);
    let mut raw = serde_json::to_value(&result).unwrap();
    raw["programs"][0][FIELD][0]["barrel"]["unknown"] = json!(9);
    assert!(matches!(
        decode_typescript_program_result(
            &request,
            &serde_json::to_vec(&raw).unwrap(),
            &Cancellation::new()
        ),
        Err(TypeScriptProgramError::Json(_)),
    ));
    raw["programs"][0][FIELD] = serde_json::Value::Null;
    assert!(matches!(
        decode_typescript_program_result(
            &request,
            &serde_json::to_vec(&raw).unwrap(),
            &Cancellation::new()
        ),
        Err(TypeScriptProgramError::Json(_)),
    ));
    result.programs[0].explicit_named_interface_reexports = None;
    assert_eq!(decode(&request, &result).unwrap(), result);
}

#[test]
fn explicit_interface_wire_refuses_inexact_fields_and_terminal_shells() {
    let (request, valid) = named();
    let changes: [fn(&mut TypeScriptProgramExplicitNamedInterfaceReexport); 5] = [
        |witness: &mut TypeScriptProgramExplicitNamedInterfaceReexport| {
            witness.import.name.end -= 1
        },
        |witness| witness.barrel.remote = witness.barrel.public,
        |witness| witness.target.declaration.start += 1,
        |witness| witness.target.declaration.end -= 1,
        |witness| witness.target.name.end -= 1,
    ];
    for change in changes {
        let mut forged = valid.clone();
        change(row(&mut forged));
        assert!(matches!(
            decode(&request, &forged),
            Err(TypeScriptProgramError::Source)
        ));
    }
    for (consumer, reexport, leaf) in [
        (
            "import type { Chosen } from './value';",
            "export { Terminal as Chosen } from './leaf';",
            "export interface Terminal {}",
        ),
        (
            "import { Other as Chosen } from './value';",
            "export { Terminal as Chosen } from './leaf';",
            "export interface Terminal {}",
        ),
        (
            "import { Chosen } from './value';",
            "export type { Terminal as Chosen } from './leaf';",
            "export interface Terminal {}",
        ),
        (
            "import { Chosen } from './value';",
            "export { Terminal as Chosen } from './leaf';",
            "export type Terminal = {}",
        ),
    ] {
        let (request, result) = exact_fixture(consumer, "Chosen", reexport, "Terminal", leaf);
        assert!(matches!(
            decode(&request, &result),
            Err(TypeScriptProgramError::Source)
        ));
    }
}

#[test]
fn explicit_interface_wire_requires_two_selected_hops_and_closed_reads() {
    let (request, valid) = named();
    for hop in 0..2 {
        let mut observed = valid.clone();
        observed.programs[0].imports[hop]
            .symbol_declaration_files
            .push(MAIN.to_owned());
        assert!(matches!(
            decode(&request, &observed),
            Err(TypeScriptProgramError::Source)
        ));
        let mut no_selected_lookup = valid.clone();
        let route = &mut no_selected_lookup.programs[0].imports[hop];
        route.lookup_end = route.lookup_start;
        assert!(matches!(
            decode(&request, &no_selected_lookup),
            Err(TypeScriptProgramError::Lookup)
        ));
    }
    let mut open = valid.clone();
    open.lookups.push(fixture().1.lookups.pop().unwrap());
    open.programs[0].lookup_end += 1;
    assert!(matches!(
        decode(&request, &open),
        Err(TypeScriptProgramError::Lookup)
    ));
    let mut no_member_read = valid.clone();
    no_member_read.lookups[4].operation = TypeScriptProgramLookupOperation::FileExists;
    assert!(matches!(
        decode(&request, &no_member_read),
        Err(TypeScriptProgramError::Lookup)
    ));
    let mut stale_read = valid.clone();
    stale_read.lookups[4].content_hash = Some("b3_stale".to_owned());
    assert!(matches!(
        decode(&request, &stale_read),
        Err(TypeScriptProgramError::Lookup)
    ));
    let mut wrong_hop = valid;
    row(&mut wrong_hop).barrel.statement.start += 1;
    assert!(matches!(
        decode(&request, &wrong_hop),
        Err(TypeScriptProgramError::Source)
    ));
}

#[test]
fn explicit_interface_wire_requires_unanimous_applicable_programs_and_bounded_rows() {
    let (mut request, mut result) = named();
    let mut profile = request.profiles[0].clone();
    profile.id = "second".to_owned();
    request.profiles.push(profile);
    let offset = result.lookups.len();
    let mut second = result.programs[0].clone();
    second.id = "second".to_owned();
    second.lookup_start += offset;
    second.lookup_end += offset;
    second.configuration_lookup_end = second.configuration_lookup_end.map(|end| end + offset);
    for lookup in &mut second.imports {
        lookup.lookup_start += offset;
        lookup.lookup_end += offset;
    }
    result.lookups.extend_from_within(..);
    result.programs.push(second);
    assert_eq!(decode(&request, &result).unwrap(), result);
    result.programs[1].explicit_named_interface_reexports = None;
    assert!(matches!(
        decode(&request, &result),
        Err(TypeScriptProgramError::Identity)
    ));
    request.limits.max_output_bytes = 8 * 1024 * 1024;
    let duplicate = row(&mut result).clone();
    result.programs[0].explicit_named_interface_reexports = Some(vec![duplicate; 4097]);
    assert!(matches!(
        decode(&request, &result),
        Err(TypeScriptProgramError::Limit)
    ));
}
