//! Source correlation for ambient-library computed-key observations.
//! These fixtures exercise the wire boundary; actual compiler declaration
//! selection is covered by the host's pinned TypeScript driver controls.

use super::*;

const MAIN: &str = "/__rootlight_project__/src/main.ts";
const LIBRARY: &str = "/__rootlight_tool__/lib/lib.es5.d.ts";

fn range(text: &str, part: &str) -> TypeScriptProgramRange {
    let start = text.find(part).unwrap();
    TypeScriptProgramRange {
        start,
        end: start + part.len(),
    }
}

fn fixture() -> (TypeScriptProgramRequest, TypeScriptProgramResult) {
    let (mut request, mut result) = super::fixture();
    let source = "\u{feff}/* λ🙂 */ const object = {[Symbol.iterator]: 1};";
    let library = "interface SymbolConstructor { readonly iterator: unique symbol; }\ndeclare var Symbol: SymbolConstructor;";
    request.sources[1].text = source.to_owned();
    request.libraries[0].text = library.to_owned();
    request.libraries[0].content_hash = rootlight_ids::content_hash(library.as_bytes()).to_string();
    let program = &mut result.programs[0];
    program.source_files[2].content_hash = request.libraries[0].content_hash.clone();
    program.imports.clear();
    let receiver_declaration = range(library, "Symbol: SymbolConstructor");
    program.library_keys = Some(vec![TypeScriptProgramLibraryKey {
        source: MAIN.to_owned(),
        property: range(source, "[Symbol.iterator]: 1"),
        bracketed_name: range(source, "[Symbol.iterator]"),
        receiver: range(source, "Symbol"),
        member: range(source, "iterator"),
        name: "iterator".to_owned(),
        receiver_target: TypeScriptProgramLibraryKeyTarget {
            path: LIBRARY.to_owned(),
            declaration: receiver_declaration,
            name: TypeScriptProgramRange {
                start: receiver_declaration.start,
                end: receiver_declaration.start + "Symbol".len(),
            },
            annotation: TypeScriptProgramRange {
                start: receiver_declaration.start + "Symbol: ".len(),
                end: receiver_declaration.end,
            },
        },
        target: TypeScriptProgramLibraryKeyTarget {
            path: LIBRARY.to_owned(),
            declaration: range(library, "readonly iterator: unique symbol"),
            name: range(library, "iterator"),
            annotation: range(library, "unique symbol"),
        },
    }]);
    (request, result)
}

#[test]
fn library_key_observations_preserve_legacy_empty_and_decoded_unicode_sources() {
    let (request, result) = fixture();
    let retained = decode(&request, &result).unwrap();
    assert_eq!(retained, result);
    let key = &retained.programs[0].library_keys.as_ref().unwrap()[0];
    assert_ne!(
        key.receiver.start,
        request.sources[1].text[..key.receiver.start]
            .encode_utf16()
            .count()
    );
    assert_eq!(
        retained.programs[0].source_files[0].file_id.as_deref(),
        Some("file-main")
    );
    assert_eq!(
        retained.programs[0].source_files[0].content_hash,
        "b3_physical_utf16_main"
    );
    let mut legacy = result.clone();
    legacy.programs[0].library_keys = None;
    assert!(
        serde_json::to_value(&legacy).unwrap()["programs"][0]
            .get("library_keys")
            .is_none()
    );
    assert_eq!(
        decode(&request, &legacy).unwrap().programs[0].library_keys,
        None
    );
    legacy.programs[0].library_keys = Some(Vec::new());
    assert_eq!(
        decode(&request, &legacy).unwrap().programs[0].library_keys,
        Some(Vec::new())
    );
}

#[test]
fn library_key_observations_reject_inexact_source_and_declaration_ranges() {
    let (request, result) = fixture();
    let mutations: &[fn(&mut TypeScriptProgramLibraryKey)] = &[
        |key| key.name = "other".to_owned(),
        |key| key.name = "iter\\u0061tor".to_owned(),
        |key| key.name = "Δ".to_owned(),
        |key| key.name = "1iterator".to_owned(),
        |key| key.receiver.end -= 1,
        |key| key.member.end -= 1,
        |key| key.property = key.bracketed_name,
        |key| key.bracketed_name.start += 1,
        |key| key.bracketed_name.end -= 1,
        |key| key.receiver = key.member,
        |key| key.target.name = key.target.annotation,
        |key| key.target.annotation.end -= 1,
        |key| key.target.declaration.end = key.target.name.end,
        |key| key.receiver_target.annotation.start += 1,
        |key| key.receiver_target.declaration.start = key.receiver_target.annotation.start,
    ];
    for mutate in mutations {
        let mut changed = result.clone();
        mutate(&mut changed.programs[0].library_keys.as_mut().unwrap()[0]);
        assert!(matches!(
            decode(&request, &changed),
            Err(TypeScriptProgramError::Source)
        ));
    }
    let mut split_scalar = result;
    let range = &mut split_scalar.programs[0].library_keys.as_mut().unwrap()[0].receiver;
    range.start = 1;
    range.end = 2;
    assert!(matches!(
        decode(&request, &split_scalar),
        Err(TypeScriptProgramError::Source)
    ));
}

#[test]
fn library_key_observations_require_member_roles_and_exact_library_hashes() {
    let (request, result) = fixture();
    let mut missing = result.clone();
    missing.programs[0]
        .source_files
        .retain(|member| member.origin != TypeScriptProgramOrigin::CompilerLibrary);
    assert!(matches!(
        decode(&request, &missing),
        Err(TypeScriptProgramError::Identity)
    ));
    let mut library_source = result.clone();
    library_source.programs[0].library_keys.as_mut().unwrap()[0].source = LIBRARY.to_owned();
    assert!(matches!(
        decode(&request, &library_source),
        Err(TypeScriptProgramError::Source)
    ));
    for receiver in [false, true] {
        let mut project_target = result.clone();
        let row = &mut project_target.programs[0].library_keys.as_mut().unwrap()[0];
        if receiver {
            row.receiver_target.path = MAIN.to_owned();
        } else {
            row.target.path = MAIN.to_owned();
        }
        assert!(matches!(
            decode(&request, &project_target),
            Err(TypeScriptProgramError::Source)
        ));
    }
    let mut changed_request = request.clone();
    changed_request.libraries[0].text.push(' ');
    assert!(matches!(
        decode(&changed_request, &result),
        Err(TypeScriptProgramError::Identity)
    ));
    let mut forged = result.clone();
    forged.programs[0].source_files[2].content_hash = "forged-library-hash".to_owned();
    changed_request.libraries[0].content_hash = "forged-library-hash".to_owned();
    assert!(matches!(
        decode(&changed_request, &forged),
        Err(TypeScriptProgramError::Identity)
    ));
}

#[test]
fn library_key_observations_reject_duplicate_or_conflicting_source_sites() {
    let (request, result) = fixture();
    let mut duplicate = result.clone();
    let keys = duplicate.programs[0].library_keys.as_mut().unwrap();
    keys.push(keys[0].clone());
    assert!(matches!(
        decode(&request, &duplicate),
        Err(TypeScriptProgramError::Identity)
    ));
    let mut conflicting = result;
    let keys = conflicting.programs[0].library_keys.as_mut().unwrap();
    let mut other = keys[0].clone();
    other.property.end += 1;
    keys.push(other);
    assert!(matches!(
        decode(&request, &conflicting),
        Err(TypeScriptProgramError::Identity)
    ));
}

#[test]
fn library_key_observations_obey_exact_driver_quota_and_cancellation() {
    let (mut request, mut result) = fixture();
    request.limits.max_output_bytes = TYPESCRIPT_PROGRAM_MAX_OUTPUT_BYTES;
    let token = "[Symbol.iterator]:1,";
    request.sources[1].text = token.repeat(4096);
    let template = result.programs[0].library_keys.as_ref().unwrap()[0].clone();
    result.programs[0].library_keys = Some(
        (0..4096)
            .map(|index| {
                let start = index * token.len();
                TypeScriptProgramLibraryKey {
                    property: TypeScriptProgramRange {
                        start,
                        end: start + token.len() - 1,
                    },
                    bracketed_name: TypeScriptProgramRange {
                        start,
                        end: start + 17,
                    },
                    receiver: TypeScriptProgramRange {
                        start: start + 1,
                        end: start + 7,
                    },
                    member: TypeScriptProgramRange {
                        start: start + 8,
                        end: start + 16,
                    },
                    ..template.clone()
                }
            })
            .collect(),
    );
    assert_eq!(
        decode(&request, &result).unwrap().programs[0]
            .library_keys
            .as_ref()
            .unwrap()
            .len(),
        4096
    );
    let mut extra = result.programs[0].library_keys.as_ref().unwrap()[0].clone();
    let start = request.sources[1].text.len();
    request.sources[1].text.push_str(token);
    for range in [
        &mut extra.property,
        &mut extra.bracketed_name,
        &mut extra.receiver,
        &mut extra.member,
    ] {
        range.start += start;
        range.end += start;
    }
    result.programs[0]
        .library_keys
        .as_mut()
        .unwrap()
        .push(extra);
    assert!(matches!(
        decode(&request, &result),
        Err(TypeScriptProgramError::Limit)
    ));
    let cancellation = Cancellation::new();
    assert!(cancellation.cancel(CancellationReason::ClientRequest));
    assert!(matches!(
        decode_typescript_program_result(
            &request,
            &serde_json::to_vec(&result).unwrap(),
            &cancellation
        ),
        Err(TypeScriptProgramError::Cancelled(_))
    ));
}
