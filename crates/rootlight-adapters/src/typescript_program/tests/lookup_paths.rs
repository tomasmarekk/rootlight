//! Negative virtual module probes preserve the compiler's spelling without
//! admitting colon-bearing captured sources, positive occupancy, or file bodies.

use super::*;

fn capture_in_both_encodings(
    request: &TypeScriptProgramRequest,
    result: &TypeScriptProgramResult,
) -> [Result<TypeScriptProgramResult, TypeScriptProgramError>; 2] {
    let literal = decode(request, result);
    let mut request = request.clone();
    request.lookup_encoding = Some(TypeScriptProgramLookupEncoding::Interned);
    let mut packet = serde_json::to_value(result).unwrap();
    packet["lookup_encoding"] = json!("interned");
    packet["lookup_rows"] = packet["lookups"].clone();
    packet["lookups"] = json!((0..result.lookups.len()).collect::<Vec<_>>());
    let interned = decode_typescript_program_result(
        &request,
        &serde_json::to_vec(&packet).unwrap(),
        &Cancellation::new(),
    );
    [literal, interned]
}

fn add_probe(
    result: &mut TypeScriptProgramResult,
    path: &str,
    operation: TypeScriptProgramLookupOperation,
    outcome: TypeScriptProgramLookupOutcome,
) {
    result.lookups.push(TypeScriptProgramLookup {
        operation,
        path: path.to_owned(),
        outcome,
        content_hash: None,
        origin: None,
        context_digest: None,
        sha256: None,
    });
    result.programs[0].lookup_end = result.lookups.len();
}

#[test]
fn negative_virtual_colon_probes_preserve_paths_and_logical_positions() {
    use TypeScriptProgramLookupOperation as Operation;
    use TypeScriptProgramLookupOutcome as Outcome;
    for operation in [Operation::FileExists, Operation::DirectoryExists] {
        for (path, context) in [
            ("/__rootlight_project__/node:stream", false),
            ("/__rootlight_project__/node_modules/node:stream", true),
            (
                "/__rootlight_project__/node_modules/@types/node:stream",
                true,
            ),
            (
                "/__rootlight_project__/node_modules/node:stream/web.d.ts",
                true,
            ),
        ] {
            let (request, mut result) = if context {
                super::package_context::fixture()
            } else {
                fixture()
            };
            add_probe(&mut result, path, operation, Outcome::KnownAbsent);
            if context {
                let probe = result.lookups.last_mut().unwrap();
                probe.origin = Some(TypeScriptProgramLookupOrigin::PackageContext);
                probe.context_digest =
                    Some(result.package_context.as_ref().unwrap().sha256.clone());
            }
            for decoded in capture_in_both_encodings(&request, &result) {
                assert_eq!(decoded.unwrap(), result);
            }
        }
    }
}

#[test]
fn negative_colon_package_probes_require_the_exact_context_absence_and_seal() {
    use TypeScriptProgramLookupOperation as Operation;
    use TypeScriptProgramLookupOutcome as Outcome;
    for operation in [Operation::FileExists, Operation::DirectoryExists] {
        let (request, mut result) = super::package_context::fixture();
        add_probe(
            &mut result,
            "/__rootlight_project__/node_modules/node:stream",
            operation,
            Outcome::KnownAbsent,
        );
        let probe = result.lookups.last_mut().unwrap();
        probe.origin = Some(TypeScriptProgramLookupOrigin::PackageContext);
        probe.context_digest = Some(result.package_context.as_ref().unwrap().sha256.clone());
        for decoded in capture_in_both_encodings(&request, &result) {
            assert_eq!(decoded.unwrap(), result);
        }
        for mutate in [
            |row: &mut TypeScriptProgramLookup| row.outcome = Outcome::NotAdmitted,
            |row: &mut TypeScriptProgramLookup| row.origin = None,
            |row: &mut TypeScriptProgramLookup| row.context_digest = None,
            |row: &mut TypeScriptProgramLookup| row.context_digest = Some("different".to_owned()),
            |row: &mut TypeScriptProgramLookup| row.content_hash = Some("forged".to_owned()),
            |row: &mut TypeScriptProgramLookup| row.sha256 = Some("ab".repeat(32)),
        ] {
            let mut changed = result.clone();
            mutate(changed.lookups.last_mut().unwrap());
            for decoded in capture_in_both_encodings(&request, &changed) {
                assert!(decoded.is_err());
            }
        }
    }
    let (request, mut result) = fixture();
    add_probe(
        &mut result,
        "/__rootlight_project__/node_modules/node:stream",
        Operation::FileExists,
        Outcome::KnownAbsent,
    );
    for decoded in capture_in_both_encodings(&request, &result) {
        assert!(decoded.is_err());
    }
}

#[test]
fn colon_lookup_exception_cannot_admit_positive_or_body_operations() {
    use TypeScriptProgramLookupOperation as Operation;
    use TypeScriptProgramLookupOutcome as Outcome;
    for operation in [
        Operation::ReadFile,
        Operation::FileExists,
        Operation::DirectoryExists,
        Operation::GetDirectories,
        Operation::ReadDirectory,
        Operation::Realpath,
    ] {
        for outcome in [Outcome::Present, Outcome::KnownAbsent, Outcome::NotAdmitted] {
            if matches!(
                operation,
                Operation::FileExists | Operation::DirectoryExists
            ) && outcome == Outcome::KnownAbsent
            {
                continue;
            }
            let (request, mut result) = fixture();
            add_probe(
                &mut result,
                "/__rootlight_project__/node:stream",
                operation,
                outcome,
            );
            for decoded in capture_in_both_encodings(&request, &result) {
                assert!(decoded.is_err());
            }
        }
    }
    let (request, mut result) = fixture();
    add_probe(
        &mut result,
        "/__rootlight_project__/node:stream",
        Operation::FileExists,
        Outcome::KnownAbsent,
    );
    result.lookups.last_mut().unwrap().content_hash = Some("forged".to_owned());
    for decoded in capture_in_both_encodings(&request, &result) {
        assert!(decoded.is_err());
    }
}

#[test]
fn virtual_colon_probes_refuse_egress_drive_aliases_and_malformed_components() {
    for path in [
        "node:stream",
        "C:/node:stream",
        "/node_modules/node:stream",
        "/unrelated/node:stream",
        "/__rootlight_tool__/lib/node:stream",
        "//__rootlight_project__/node:stream",
        "/__rootlight_project__/../node:stream",
        "/__rootlight_project__/node:stream/./web",
        "/__rootlight_project__/node:stream//web",
        "/__rootlight_project__/node:stream/",
        "/__rootlight_project__/node:stream\\web",
        "/__rootlight_project__/C:/node:stream",
        "/__rootlight_project__/C:node:stream",
        "/__rootlight_project__/node:stream\0",
        "/__rootlight_project__/node:stream\n",
    ] {
        let (request, mut result) = fixture();
        add_probe(
            &mut result,
            path,
            TypeScriptProgramLookupOperation::FileExists,
            TypeScriptProgramLookupOutcome::KnownAbsent,
        );
        for decoded in capture_in_both_encodings(&request, &result) {
            assert!(decoded.is_err(), "{path:?}");
        }
    }
}

#[test]
fn colon_probe_admission_does_not_change_captured_source_or_member_paths() {
    let (mut request, result) = fixture();
    request.sources[1].path = "src/node:stream.ts".to_owned();
    assert!(request.validate(&Cancellation::new()).is_err());
    let (request, mut result) = (fixture().0, result);
    result.programs[0].source_files[0].path =
        "/__rootlight_project__/src/node:stream.ts".to_owned();
    for decoded in capture_in_both_encodings(&request, &result) {
        assert!(decoded.is_err());
    }
}
