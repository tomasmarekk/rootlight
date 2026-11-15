//! Local unique-symbol observations retain decoded source ownership and quotas.
//! These wire controls use forward closure references deliberately: declaration
//! ordering is not a claim about execution reaching a const initializer.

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

fn local_ranges(text: &str, key: &mut TypeScriptProgramLocalKey) {
    key.declaration = range(text, "κ = Symbol('tag')");
    key.declaration_name = TypeScriptProgramRange {
        start: key.declaration.start,
        end: key.declaration.start + "κ".len(),
    };
    key.initializer = range(text, "Symbol('tag')");
    key.callee = range(text, "Symbol");
}

fn fixture() -> (TypeScriptProgramRequest, TypeScriptProgramResult) {
    let (mut request, mut result) = super::fixture();
    let text = "\u{feff}/* λ😀 */ function later(){return {[κ]:1};}\nconst κ = Symbol('tag');";
    let library = "interface SymbolConstructor {} declare var Symbol: SymbolConstructor;";
    request.sources[1].text = text.to_owned();
    request.libraries[0].text = library.to_owned();
    request.libraries[0].content_hash = rootlight_ids::content_hash(library.as_bytes()).to_string();
    let program = &mut result.programs[0];
    program.source_files[2].content_hash = request.libraries[0].content_hash.clone();
    program.imports.clear();
    let receiver = range(library, "Symbol: SymbolConstructor");
    let mut key = TypeScriptProgramLocalKey {
        source: MAIN.to_owned(),
        property: range(text, "[κ]:1"),
        bracketed_name: range(text, "[κ]"),
        key_use: range(text, "κ"),
        name: "κ".to_owned(),
        declaration: range(text, "κ = Symbol('tag')"),
        declaration_name: range(text, "κ"),
        initializer: range(text, "Symbol('tag')"),
        callee: range(text, "Symbol"),
        receiver_target: TypeScriptProgramLibraryKeyTarget {
            path: LIBRARY.to_owned(),
            declaration: receiver,
            name: TypeScriptProgramRange {
                start: receiver.start,
                end: receiver.start + 6,
            },
            annotation: TypeScriptProgramRange {
                start: receiver.start + 8,
                end: receiver.end,
            },
        },
    };
    local_ranges(text, &mut key);
    program.local_keys = Some(vec![key]);
    (request, result)
}

#[test]
fn local_key_observations_preserve_legacy_empty_and_forward_unicode_ranges() {
    let (request, result) = fixture();
    let retained = decode(&request, &result).unwrap();
    assert_eq!(retained, result);
    let key = &retained.programs[0].local_keys.as_ref().unwrap()[0];
    assert!(key.property.end < key.declaration.start);
    assert_eq!(key.key_use.end - key.key_use.start, 2);
    assert_ne!(
        key.key_use.start,
        request.sources[1].text[..key.key_use.start]
            .encode_utf16()
            .count()
    );
    let mut old = result;
    old.programs[0].local_keys = None;
    assert!(
        serde_json::to_value(&old).unwrap()["programs"][0]
            .get("local_keys")
            .is_none()
    );
    assert_eq!(decode(&request, &old).unwrap().programs[0].local_keys, None);
    old.programs[0].local_keys = Some(Vec::new());
    assert_eq!(
        decode(&request, &old).unwrap().programs[0].local_keys,
        Some(Vec::new())
    );
}

#[test]
fn local_key_observations_refuse_wrong_names_boundaries_and_initializer_ownership() {
    let (request, result) = fixture();
    let mutations: &[fn(&mut TypeScriptProgramLocalKey)] = &[
        |key| key.name = "other".to_owned(),
        |key| key.name = "\\u03ba".to_owned(),
        |key| key.key_use.end -= 1,
        |key| key.property = key.bracketed_name,
        |key| key.bracketed_name.start += 1,
        |key| key.declaration = key.property,
        |key| key.declaration_name = key.key_use,
        |key| key.declaration.start += 1,
        |key| key.initializer.end += 1,
        |key| key.initializer.start += 1,
        |key| key.callee.end -= 1,
        |key| key.callee = key.declaration_name,
        |key| key.receiver_target.annotation.end -= 1,
        |key| key.receiver_target.declaration.end = key.receiver_target.name.end,
    ];
    for mutate in mutations {
        let mut changed = result.clone();
        mutate(&mut changed.programs[0].local_keys.as_mut().unwrap()[0]);
        assert!(matches!(
            decode(&request, &changed),
            Err(TypeScriptProgramError::Source)
        ));
    }
}

#[test]
fn local_key_observations_require_current_project_and_authenticated_library_members() {
    let (request, result) = fixture();
    let mut missing = result.clone();
    missing.programs[0]
        .source_files
        .retain(|file| file.path != MAIN);
    missing.programs[0].root_files.clear();
    assert!(matches!(
        decode(&request, &missing),
        Err(TypeScriptProgramError::Identity)
    ));
    let mut library_source = result.clone();
    library_source.programs[0].local_keys.as_mut().unwrap()[0].source = LIBRARY.to_owned();
    assert!(matches!(
        decode(&request, &library_source),
        Err(TypeScriptProgramError::Source)
    ));
    let mut project_receiver = result.clone();
    project_receiver.programs[0].local_keys.as_mut().unwrap()[0]
        .receiver_target
        .path = MAIN.to_owned();
    assert!(matches!(
        decode(&request, &project_receiver),
        Err(TypeScriptProgramError::Source)
    ));
    let mut forged = request;
    forged.libraries[0].text.push(' ');
    assert!(matches!(
        decode(&forged, &result),
        Err(TypeScriptProgramError::Identity)
    ));
}

#[test]
fn local_key_observations_refuse_duplicate_or_conflicting_property_sites() {
    let (request, result) = fixture();
    for change_full in [false, true] {
        let mut duplicate = result.clone();
        let rows = duplicate.programs[0].local_keys.as_mut().unwrap();
        let mut other = rows[0].clone();
        if change_full {
            other.property.end += 1;
        }
        rows.push(other);
        assert!(matches!(
            decode(&request, &duplicate),
            Err(TypeScriptProgramError::Identity)
        ));
    }
}

#[test]
fn local_key_observations_enforce_exact_row_quota_and_cancel_without_partial_result() {
    let (mut request, mut result) = fixture();
    request.limits.max_output_bytes = TYPESCRIPT_PROGRAM_MAX_OUTPUT_BYTES;
    let token = "[κ]:1,";
    request.sources[1].text = format!("{}\nconst κ = Symbol('tag');", token.repeat(4096));
    let mut template = result.programs[0].local_keys.as_ref().unwrap()[0].clone();
    local_ranges(&request.sources[1].text, &mut template);
    result.programs[0].local_keys = Some(
        (0..4096)
            .map(|index| {
                let start = index * token.len();
                TypeScriptProgramLocalKey {
                    property: TypeScriptProgramRange {
                        start,
                        end: start + token.len() - 1,
                    },
                    bracketed_name: TypeScriptProgramRange {
                        start,
                        end: start + 4,
                    },
                    key_use: TypeScriptProgramRange {
                        start: start + 1,
                        end: start + 3,
                    },
                    ..template.clone()
                }
            })
            .collect(),
    );
    assert_eq!(
        decode(&request, &result).unwrap().programs[0]
            .local_keys
            .as_ref()
            .unwrap()
            .len(),
        4096
    );
    let start = request.sources[1].text.len();
    request.sources[1].text.push_str(token);
    result.programs[0]
        .local_keys
        .as_mut()
        .unwrap()
        .push(TypeScriptProgramLocalKey {
            property: TypeScriptProgramRange {
                start,
                end: start + token.len() - 1,
            },
            bracketed_name: TypeScriptProgramRange {
                start,
                end: start + 4,
            },
            key_use: TypeScriptProgramRange {
                start: start + 1,
                end: start + 3,
            },
            ..template
        });
    assert!(matches!(
        decode(&request, &result),
        Err(TypeScriptProgramError::Limit)
    ));
    let cancellation = Cancellation::new();
    cancellation.cancel(CancellationReason::ClientRequest);
    assert!(matches!(
        decode_typescript_program_result(
            &request,
            &serde_json::to_vec(&result).unwrap(),
            &cancellation
        ),
        Err(TypeScriptProgramError::Cancelled(_))
    ));
}
