//! Transport and source-authority controls for directly imported Function calls.

use super::*;

const FIELD: &str = "direct_imported_function_calls";
const MAIN: &str = "/__rootlight_project__/src/main.ts";
const PROVIDER: &str = "/__rootlight_project__/src/value.ts";
const BODY: &str = "export function make(count: number) { return { count }; }";

fn span(text: &str, written: &str) -> TypeScriptProgramRange {
    let start = text.find(written).unwrap();
    TypeScriptProgramRange {
        start,
        end: start + written.len(),
    }
}

fn call_fixture(
    clause: &str,
    imported: Option<&str>,
    module: &str,
    invocation: &str,
    provider: &str,
) -> (TypeScriptProgramRequest, TypeScriptProgramResult) {
    let (mut request, mut result) = fixture();
    let literal_text = format!("'{module}'");
    let import = format!("import {clause} from {literal_text};");
    let consumer = format!("/*🧭*/ {import}\n{invocation};\nother();");
    request.sources[1].text.clone_from(&consumer);
    request.sources[2].text = provider.to_owned();
    let statement = span(&consumer, &import);
    let module_literal = span(&consumer, &literal_text);
    let call = span(&consumer, invocation);
    let program = &mut result.programs[0];
    let observed = &mut program.imports[0];
    observed.statement_start = statement.start;
    observed.statement_end = statement.end;
    observed.literal_start = module_literal.start;
    observed.literal_end = module_literal.end;
    observed.literal = module.to_owned();
    observed.compiler_import = Some(true);
    observed.side_effect_only = Some(false);
    observed.lookup_end = 3;
    program.configuration_lookup_end = Some(1);
    program.configuration_diagnostics = Some(Vec::new());
    result.lookups[3] = TypeScriptProgramLookup {
        operation: TypeScriptProgramLookupOperation::ReadFile,
        ..result.lookups[2].clone()
    };
    program.direct_imported_function_calls =
        Some(vec![TypeScriptProgramDirectImportedFunctionCall {
            source: MAIN.to_owned(),
            call,
            callee: TypeScriptProgramRange {
                start: call.start,
                end: call.start + 4,
            },
            import: TypeScriptProgramDirectClassImport {
                statement,
                module_literal,
                local: span(&consumer, "read"),
                imported: imported.map(|written| span(&consumer, written)),
            },
            target: TypeScriptProgramDirectFunctionTarget {
                path: PROVIDER.to_owned(),
                declaration: TypeScriptProgramRange {
                    start: 0,
                    end: provider.len(),
                },
                name: span(provider, "make"),
                body: TypeScriptProgramRange {
                    start: provider.find('{').unwrap(),
                    end: provider.len(),
                },
            },
        }]);
    (request, result)
}

fn named() -> (TypeScriptProgramRequest, TypeScriptProgramResult) {
    call_fixture("{ make as read }", Some("make"), "./value", "read(9)", BODY)
}

fn call(result: &mut TypeScriptProgramResult) -> &mut TypeScriptProgramDirectImportedFunctionCall {
    &mut result.programs[0]
        .direct_imported_function_calls
        .as_mut()
        .unwrap()[0]
}

#[test]
fn direct_function_wire_accepts_written_named_default_async_and_complex_arguments() {
    for (clause, imported, module, invocation, provider) in [
        ("{ make as read }", Some("make"), "./value", "read(9)", BODY),
        (
            "{ make as read }",
            Some("make"),
            "qualified/value",
            "read<number>(9)",
            BODY,
        ),
        (
            "read",
            None,
            "./value",
            "read(9)",
            "export default function make(count: number) { return count; }",
        ),
        (
            "{ make as read }",
            Some("make"),
            "./value",
            "read(9)",
            "export async function make(count: number) { return count; }",
        ),
        (
            "{ make as read }",
            Some("make"),
            "./value",
            "read(() => /[^{]/.test('x'))",
            "export function* make(count: number) { yield /[^(]*\\)/.test('x'); }",
        ),
        (
            "{ make as read }",
            Some("make"),
            "./value",
            "read(\x60outer \u{24}{\x60inner \u{24}{/[}]/.test('x')}\x60}\x60)",
            "export function make(count: number) { return (count / 2) / 3; }",
        ),
    ] {
        let (request, result) = call_fixture(clause, imported, module, invocation, provider);
        assert_eq!(decode(&request, &result).unwrap(), result, "{provider}");
    }
}

#[test]
fn direct_function_wire_keeps_old_packets_and_rejects_untyped_fields() {
    let (request, mut result) = named();
    let mut malformed = serde_json::to_value(&result).unwrap();
    malformed["programs"][0][FIELD][0]["target"]["unknown"] = json!(true);
    assert!(matches!(
        decode_typescript_program_result(
            &request,
            &serde_json::to_vec(&malformed).unwrap(),
            &Cancellation::new()
        ),
        Err(TypeScriptProgramError::Json(_))
    ));
    let mut malformed = serde_json::to_value(&result).unwrap();
    malformed["programs"][0][FIELD] = serde_json::Value::Null;
    assert!(matches!(
        decode_typescript_program_result(
            &request,
            &serde_json::to_vec(&malformed).unwrap(),
            &Cancellation::new()
        ),
        Err(TypeScriptProgramError::Json(_))
    ));
    result.programs[0].direct_imported_function_calls = None;
    assert_eq!(decode(&request, &result).unwrap(), result);
}

#[test]
fn direct_function_wire_refuses_wrong_role_export_or_extended_body() {
    for (clause, imported, invocation, provider) in [
        ("{ make as read }", Some("make"), "read?.(9)", BODY),
        (
            "type read",
            None,
            "read(9)",
            "export default function make() {}",
        ),
        (
            "{ make as read }",
            Some("make"),
            "read(9)",
            "function make(count: number) {}",
        ),
        (
            "{ make as read }",
            Some("make"),
            "read(9)",
            "export default function make() {}",
        ),
        (
            "{ make as read }",
            Some("make"),
            "read(9)",
            "export function make() {} function unrelated() {}",
        ),
    ] {
        let (request, result) = call_fixture(clause, imported, "./value", invocation, provider);
        assert!(
            matches!(
                decode(&request, &result),
                Err(TypeScriptProgramError::Source)
            ),
            "{provider}"
        );
    }
    let (request, mut result) = named();
    call(&mut result).call.end = request.sources[1].text.len() - 1;
    assert!(matches!(
        decode(&request, &result),
        Err(TypeScriptProgramError::Source)
    ));
}

#[test]
fn direct_function_wire_refuses_stale_or_incomplete_selected_trace() {
    let (request, valid) = named();
    let mut stale = valid.clone();
    stale.lookups[3].operation = TypeScriptProgramLookupOperation::FileExists;
    assert!(matches!(
        decode(&request, &stale),
        Err(TypeScriptProgramError::Lookup)
    ));

    let mut unknown = valid.clone();
    unknown.lookups.push(fixture().1.lookups.pop().unwrap());
    unknown.programs[0].lookup_end += 1;
    assert_eq!(decode(&request, &unknown).unwrap(), unknown);
    unknown.programs[0].imports[0].lookup_end += 2;
    assert!(matches!(
        decode(&request, &unknown),
        Err(TypeScriptProgramError::Lookup)
    ));

    let mut changed = valid;
    changed.programs[0].source_files[1].file_id = Some("foreign".to_owned());
    assert!(matches!(
        decode(&request, &changed),
        Err(TypeScriptProgramError::Identity)
    ));
}

#[test]
fn direct_function_wire_requires_all_applicable_programs() {
    let (mut request, mut result) = named();
    let mut profile = request.profiles[0].clone();
    profile.id = "second".to_owned();
    request.profiles.push(profile);
    let mut second = result.programs[0].clone();
    second.id = "second".to_owned();
    let offset = result.lookups.len();
    second.lookup_start += offset;
    second.lookup_end += offset;
    second.configuration_lookup_end = second.configuration_lookup_end.map(|end| end + offset);
    for observed in &mut second.imports {
        observed.lookup_start += offset;
        observed.lookup_end += offset;
    }
    result.lookups.extend_from_within(..);
    result.programs.push(second);
    assert_eq!(decode(&request, &result).unwrap(), result);
    result.programs[1].direct_imported_function_calls = None;
    assert!(matches!(
        decode(&request, &result),
        Err(TypeScriptProgramError::Identity)
    ));
}
