//! Package witnesses correlate exact inventories, origins and lookup availability.
//! Python JSON/SHA reference material is independent of the Rust implementation;
//! these transport controls grant no physical source-owner or project authority.

use super::*;
use rootlight_crypto::Sha256;
use serde::Serialize;

const ROOT: &str = "/__rootlight_project__/node_modules";
const PACKAGE: &str = "/__rootlight_project__/node_modules/reviewed-package";
const DECLARATION: &str = "/__rootlight_project__/node_modules/reviewed-package/index.d.ts";
const GOLDEN: &str = "2ac0d4502b62c84ad7da533c89ba3067c1189566912db76f8f821a43b3b98b9a";

pub(super) fn fixture() -> (TypeScriptProgramRequest, TypeScriptProgramResult) {
    let (mut request, mut result) = super::fixture();
    let reference: serde_json::Value =
        serde_json::from_str(include_str!("package_context_fixture.json")).unwrap();
    request.package_context =
        Some(serde_json::from_value(reference["request_context"].clone()).unwrap());
    result.package_context =
        Some(serde_json::from_value(reference["result_inventory"].clone()).unwrap());
    assert_eq!(result.package_context.as_ref().unwrap().sha256, GOLDEN);
    result.lookups[3].outcome = TypeScriptProgramLookupOutcome::KnownAbsent;
    result.lookups[3].origin = Some(TypeScriptProgramLookupOrigin::PackageContext);
    result.lookups[3].context_digest = Some(GOLDEN.to_owned());
    let file = &request.package_context.as_ref().unwrap().files[0];
    result.programs[0]
        .source_files
        .push(TypeScriptProgramMember {
            path: file.path.clone(),
            origin: TypeScriptProgramOrigin::PackageContext,
            file_id: None,
            content_hash: file.content_hash.clone(),
            sha256: Some(file.sha256.clone()),
        });
    (request, result)
}

fn lookup(
    request: &TypeScriptProgramRequest,
    result: &mut TypeScriptProgramResult,
    operation: TypeScriptProgramLookupOperation,
    path: &str,
    outcome: TypeScriptProgramLookupOutcome,
    context: bool,
) {
    let file = request
        .package_context
        .as_ref()
        .unwrap()
        .files
        .iter()
        .find(|file| file.path == path);
    let present = outcome == TypeScriptProgramLookupOutcome::Present;
    result.lookups.push(TypeScriptProgramLookup {
        operation,
        path: path.to_owned(),
        outcome,
        content_hash: present
            .then_some(file)
            .flatten()
            .map(|file| file.content_hash.clone()),
        origin: context.then_some(TypeScriptProgramLookupOrigin::PackageContext),
        context_digest: context.then(|| result.package_context.as_ref().unwrap().sha256.clone()),
        sha256: (present && context)
            .then_some(file)
            .flatten()
            .map(|file| file.sha256.clone()),
    });
    result.programs[0].lookup_end = result.lookups.len();
}

fn digest(bytes: impl AsRef<[u8]>) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[derive(Serialize)]
struct DirectorySeal<'a> {
    complete: bool,
    entries: &'a [TypeScriptProgramPackageEntry],
}

fn reseal_directory(directory: &mut TypeScriptProgramPackageDirectory) {
    directory.sha256 = digest(
        serde_json::to_vec(&DirectorySeal {
            complete: true,
            entries: &directory.entries,
        })
        .unwrap(),
    );
}

#[derive(Serialize)]
struct InventorySeal<'a> {
    schema: &'a str,
    directories: &'a [TypeScriptProgramPackageDirectory],
    absent: &'a [TypeScriptProgramPackageAbsence],
    files: &'a [TypeScriptProgramPackageFileInventory],
    #[serde(skip_serializing_if = "Option::is_none")]
    virtual_realpaths: Option<&'a [String]>,
}

fn echo(request: &TypeScriptProgramRequest) -> TypeScriptProgramPackageContextInventory {
    let context = request.package_context.as_ref().unwrap();
    let files = context
        .files
        .iter()
        .map(|file| TypeScriptProgramPackageFileInventory {
            path: file.path.clone(),
            kind: file.kind,
            bytes: file.text.len(),
            content_hash: file.content_hash.clone(),
            sha256: file.sha256.clone(),
        })
        .collect::<Vec<_>>();
    let sha256 = digest(
        serde_json::to_vec(&InventorySeal {
            schema: &context.schema,
            directories: &context.directories,
            absent: &context.absent,
            files: &files,
            virtual_realpaths: context.virtual_realpaths.as_deref(),
        })
        .unwrap(),
    );
    TypeScriptProgramPackageContextInventory {
        schema: context.schema.clone(),
        directories: context.directories.clone(),
        absent: context.absent.clone(),
        files,
        virtual_realpaths: context.virtual_realpaths.clone(),
        sha256,
    }
}

#[test]
fn package_context_matches_independent_sha_inventory_and_never_receives_project_file_identity() {
    let (request, result) = fixture();
    assert_eq!(echo(&request), *result.package_context.as_ref().unwrap());
    let accepted = decode(&request, &result).unwrap();
    let member = accepted.programs[0].source_files.last().unwrap();
    assert_eq!(member.origin, TypeScriptProgramOrigin::PackageContext);
    assert!(member.file_id.is_none());
    assert!(member.sha256.is_some());
    for mutate in [
        |result: &mut TypeScriptProgramResult| {
            result.programs[0].source_files.last_mut().unwrap().file_id =
                Some("forged-project-file".to_owned())
        },
        |result: &mut TypeScriptProgramResult| {
            result.programs[0].source_files.last_mut().unwrap().origin =
                TypeScriptProgramOrigin::Project
        },
        |result: &mut TypeScriptProgramResult| {
            result.programs[0].source_files.last_mut().unwrap().origin =
                TypeScriptProgramOrigin::CompilerLibrary
        },
        |result: &mut TypeScriptProgramResult| {
            result.programs[0].source_files.last_mut().unwrap().sha256 = None
        },
        |result: &mut TypeScriptProgramResult| {
            result.programs[0].source_files[0].sha256 = Some("a".repeat(64))
        },
    ] {
        let mut changed = result.clone();
        mutate(&mut changed);
        assert!(decode(&request, &changed).is_err());
    }
}

#[test]
fn package_context_correlates_all_operations_and_kind_sensitive_absence_without_omission_authority()
{
    use TypeScriptProgramLookupOperation as Op;
    use TypeScriptProgramLookupOutcome as Out;
    let (request, mut result) = fixture();
    for operation in [
        Op::ReadFile,
        Op::FileExists,
        Op::DirectoryExists,
        Op::GetDirectories,
        Op::ReadDirectory,
        Op::Realpath,
    ] {
        let directory = matches!(
            operation,
            Op::DirectoryExists | Op::GetDirectories | Op::ReadDirectory
        );
        lookup(
            &request,
            &mut result,
            operation,
            DECLARATION,
            if directory {
                Out::KnownAbsent
            } else {
                Out::Present
            },
            true,
        );
        lookup(
            &request,
            &mut result,
            operation,
            PACKAGE,
            if directory || operation == Op::Realpath {
                Out::Present
            } else {
                Out::KnownAbsent
            },
            true,
        );
        lookup(
            &request,
            &mut result,
            operation,
            &format!("{ROOT}/unavailable"),
            Out::NotAdmitted,
            true,
        );
        lookup(
            &request,
            &mut result,
            operation,
            &format!("{PACKAGE}/runtime.js"),
            Out::NotAdmitted,
            true,
        );
        lookup(
            &request,
            &mut result,
            operation,
            &format!("{PACKAGE}/missing.d.ts"),
            Out::KnownAbsent,
            true,
        );
        lookup(
            &request,
            &mut result,
            operation,
            "/node_modules",
            if directory {
                Out::KnownAbsent
            } else {
                Out::NotAdmitted
            },
            directory,
        );
        lookup(
            &request,
            &mut result,
            operation,
            "/node_modules/missing.d.ts",
            Out::KnownAbsent,
            true,
        );
        lookup(
            &request,
            &mut result,
            operation,
            &format!("{PACKAGE}/runtime.js/child"),
            Out::KnownAbsent,
            true,
        );
    }
    decode(&request, &result).unwrap();
    for index in 4..result.lookups.len() {
        let mut changed = result.clone();
        changed.lookups[index].outcome = if result.lookups[index].outcome == Out::Present {
            Out::NotAdmitted
        } else {
            Out::Present
        };
        assert!(decode(&request, &changed).is_err(), "lookup {index}");
    }
    let (mut request, mut result) = fixture();
    request
        .package_context
        .as_mut()
        .unwrap()
        .absent
        .push(TypeScriptProgramPackageAbsence {
            path: "/__rootlight_project__/src/node_modules/missing.json".to_owned(),
            kind: TypeScriptProgramPackageEntryKind::File,
        });
    request
        .package_context
        .as_mut()
        .unwrap()
        .absent
        .sort_by(|a, b| a.path.encode_utf16().cmp(b.path.encode_utf16()));
    result.package_context = Some(echo(&request));
    result.lookups[3].context_digest =
        Some(result.package_context.as_ref().unwrap().sha256.clone());
    lookup(
        &request,
        &mut result,
        Op::FileExists,
        "/__rootlight_project__/src/node_modules/missing.json",
        Out::KnownAbsent,
        true,
    );
    lookup(
        &request,
        &mut result,
        Op::DirectoryExists,
        "/__rootlight_project__/src/node_modules/missing.json",
        Out::NotAdmitted,
        false,
    );
    lookup(
        &request,
        &mut result,
        Op::Realpath,
        "/__rootlight_project__/src/node_modules/missing.json",
        Out::NotAdmitted,
        false,
    );
    decode(&request, &result).unwrap();
}

#[test]
fn package_context_lookup_origin_seals_and_positive_hashes_cannot_be_dropped_or_donated() {
    use TypeScriptProgramLookupOperation as Op;
    use TypeScriptProgramLookupOutcome as Out;
    let (request, mut result) = fixture();
    lookup(
        &request,
        &mut result,
        Op::ReadFile,
        DECLARATION,
        Out::Present,
        true,
    );
    lookup(
        &request,
        &mut result,
        Op::DirectoryExists,
        PACKAGE,
        Out::Present,
        true,
    );
    lookup(
        &request,
        &mut result,
        Op::ReadFile,
        &format!("{PACKAGE}/runtime.js"),
        Out::NotAdmitted,
        true,
    );
    decode(&request, &result).unwrap();
    for index in [3, 4, 5, 6] {
        for mutation in 0..5 {
            let mut changed = result.clone();
            match mutation {
                0 => changed.lookups[index].origin = None,
                1 => changed.lookups[index].context_digest = None,
                2 => changed.lookups[index].context_digest = Some("0".repeat(64)),
                3 => changed.lookups[index].sha256 = Some("f".repeat(64)),
                _ => changed.lookups[index].content_hash = Some("forged-positive".to_owned()),
            }
            assert!(
                decode(&request, &changed).is_err(),
                "lookup {index}, mutation {mutation}"
            );
        }
    }
    let mut original = result.clone();
    original.lookups[0].origin = Some(TypeScriptProgramLookupOrigin::PackageContext);
    original.lookups[0].context_digest = Some(GOLDEN.to_owned());
    assert!(decode(&request, &original).is_err());
}

#[test]
fn package_context_echo_is_exact_and_optional_legacy_fields_remain_absent() {
    let (legacy_request, legacy_result) = super::fixture();
    decode(&legacy_request, &legacy_result).unwrap();
    assert!(
        !serde_json::to_value(&legacy_request)
            .unwrap()
            .as_object()
            .unwrap()
            .contains_key("package_context")
    );
    assert!(
        !serde_json::to_value(&legacy_result)
            .unwrap()
            .as_object()
            .unwrap()
            .contains_key("package_context")
    );
    for request in [true, false] {
        let mut packet = if request {
            serde_json::to_value(&legacy_request).unwrap()
        } else {
            serde_json::to_value(&legacy_result).unwrap()
        };
        packet["package_context"] = serde_json::Value::Null;
        if request {
            assert!(serde_json::from_value::<TypeScriptProgramRequest>(packet).is_err());
        } else {
            assert!(serde_json::from_value::<TypeScriptProgramResult>(packet).is_err());
        }
    }
    let (request, result) = fixture();
    for mutation in 0..8 {
        let mut changed = result.clone();
        match mutation {
            0 => changed.package_context = None,
            1 => changed.package_context.as_mut().unwrap().sha256 = "0".repeat(64),
            2 => changed.package_context.as_mut().unwrap().directories[0]
                .entries
                .pop()
                .map(|_| ())
                .unwrap(),
            3 => changed.package_context.as_mut().unwrap().files[0].bytes += 1,
            4 => {
                changed.package_context.as_mut().unwrap().files[0].content_hash =
                    "other-owner".to_owned()
            }
            5 => changed.package_context.as_mut().unwrap().files[0].sha256 = "0".repeat(64),
            6 => changed.package_context.as_mut().unwrap().files.reverse(),
            _ => changed.package_context.as_mut().unwrap().absent.clear(),
        }
        assert!(decode(&request, &changed).is_err());
    }
    let mut unsolicited = legacy_result;
    unsolicited.package_context = result.package_context;
    assert!(decode(&legacy_request, &unsolicited).is_err());
}

#[test]
fn package_context_rejects_forged_complete_lists_hashes_scope_kinds_and_native_collisions() {
    let (request, _) = fixture();
    let mutations: Vec<fn(&mut TypeScriptProgramPackageContext)> = vec![
        |c| c.schema = "other".to_owned(),
        |c| c.directories[0].complete = false,
        |c| c.directories[0].sha256 = "0".repeat(64),
        |c| c.files[0].sha256 = "0".repeat(64),
        |c| c.files[0].text.push('x'),
        |c| c.files[0].path = "/physical/node_modules/a.d.ts".to_owned(),
        |c| c.files[0].path = format!("{PACKAGE}/../a.d.ts"),
        |c| c.files[0].path = format!("{PACKAGE}\\a.d.ts"),
        |c| c.files[0].path = format!("{PACKAGE}/runtime.js"),
        |c| c.directories.reverse(),
        |c| c.files.reverse(),
        |c| c.directories.push(c.directories[0].clone()),
        |c| {
            c.absent.push(TypeScriptProgramPackageAbsence {
                path: ROOT.to_owned(),
                kind: TypeScriptProgramPackageEntryKind::Directory,
            })
        },
        |c| {
            c.directories[1].entries.clear();
            reseal_directory(&mut c.directories[1]);
        },
        |c| {
            c.directories[0].entries[0].kind = TypeScriptProgramPackageEntryKind::File;
            reseal_directory(&mut c.directories[0]);
        },
        |c| {
            c.directories[1].entries[0].kind = TypeScriptProgramPackageEntryKind::Directory;
            reseal_directory(&mut c.directories[1]);
        },
        |c| {
            c.directories[1].entries[0].name = "INDEX.d.ts".to_owned();
            reseal_directory(&mut c.directories[1]);
        },
        |c| {
            c.directories[1]
                .entries
                .push(TypeScriptProgramPackageEntry {
                    name: "é".to_owned(),
                    kind: TypeScriptProgramPackageEntryKind::File,
                });
            c.directories[1]
                .entries
                .push(TypeScriptProgramPackageEntry {
                    name: "e\u{301}".to_owned(),
                    kind: TypeScriptProgramPackageEntryKind::File,
                });
            c.directories[1]
                .entries
                .sort_by(|a, b| a.name.encode_utf16().cmp(b.name.encode_utf16()));
            reseal_directory(&mut c.directories[1]);
        },
        |c| {
            c.directories[1]
                .entries
                .push(TypeScriptProgramPackageEntry {
                    name: "\u{85}".to_owned(),
                    kind: TypeScriptProgramPackageEntryKind::File,
                });
            reseal_directory(&mut c.directories[1]);
        },
        |c| {
            c.files[1].text = "[]".to_owned();
            c.files[1].sha256 = digest(&c.files[1].text);
        },
        |c| {
            c.directories[1]
                .entries
                .extend(["i", "ı"].map(|name| TypeScriptProgramPackageEntry {
                    name: name.to_owned(),
                    kind: TypeScriptProgramPackageEntryKind::File,
                }));
            c.directories[1]
                .entries
                .sort_by(|a, b| a.name.encode_utf16().cmp(b.name.encode_utf16()));
            reseal_directory(&mut c.directories[1]);
        },
        |c| {
            c.files[1].text = "{broken".to_owned();
            c.files[1].sha256 = digest(&c.files[1].text);
        },
    ];
    for (index, mutate) in mutations.into_iter().enumerate() {
        let mut changed = request.clone();
        mutate(changed.package_context.as_mut().unwrap());
        assert!(
            changed.validate(&Cancellation::new()).is_err(),
            "mutation {index}"
        );
    }
    for case in 0..3 {
        let mut changed = request.clone();
        changed.sources.push(TypeScriptProgramSource {
            path: "node_modules/reviewed-package/deep/existing.d.ts".to_owned(),
            text: "interface Existing {}".to_owned(),
            file_id: "existing".to_owned(),
            content_hash: "native-existing".to_owned(),
        });
        if case != 0 {
            let context = changed.package_context.as_mut().unwrap();
            context.directories[1].entries.insert(
                0,
                TypeScriptProgramPackageEntry {
                    name: "deep".to_owned(),
                    kind: TypeScriptProgramPackageEntryKind::Directory,
                },
            );
            reseal_directory(&mut context.directories[1]);
            let mut deep = TypeScriptProgramPackageDirectory {
                path: format!("{PACKAGE}/deep"),
                complete: true,
                entries: vec![TypeScriptProgramPackageEntry {
                    name: "existing.d.ts".to_owned(),
                    kind: TypeScriptProgramPackageEntryKind::File,
                }],
                sha256: String::new(),
            };
            reseal_directory(&mut deep);
            context.directories.push(deep);
            changed.validate(&Cancellation::new()).unwrap();
        }
        if case == 1 {
            changed.package_context.as_mut().unwrap().absent.push(
                TypeScriptProgramPackageAbsence {
                    path: format!("{PACKAGE}/DEEP"),
                    kind: TypeScriptProgramPackageEntryKind::Directory,
                },
            );
        }
        if case == 2 {
            changed.package_context.as_mut().unwrap().absent.push(
                TypeScriptProgramPackageAbsence {
                    path: format!("{PACKAGE}/deep/EXISTING.d.ts"),
                    kind: TypeScriptProgramPackageEntryKind::File,
                },
            );
        }
        changed
            .package_context
            .as_mut()
            .unwrap()
            .absent
            .sort_by(|a, b| a.path.encode_utf16().cmp(b.path.encode_utf16()));
        assert!(changed.validate(&Cancellation::new()).is_err());
    }
}

#[test]
fn nested_package_root_is_grounded_when_captured_sources_arrive() {
    let (mut request, _) = fixture();
    let mut directory = TypeScriptProgramPackageDirectory {
        path: "/__rootlight_project__/packages/app/node_modules".to_owned(),
        complete: true,
        entries: Vec::new(),
        sha256: String::new(),
    };
    reseal_directory(&mut directory);
    let context = request.package_context.as_mut().unwrap();
    context.directories = vec![directory];
    context.absent.clear();
    context.files.clear();

    let cancellation = Cancellation::new();
    let mut template = request.clone();
    template.sources.clear();
    template.validate_template(&cancellation).unwrap();
    assert!(matches!(
        request.validate(&cancellation),
        Err(TypeScriptProgramError::Identity)
    ));

    request.sources.push(TypeScriptProgramSource {
        path: "packages/app/consumer.ts".to_owned(),
        text: "export const consumer = 1;".to_owned(),
        file_id: "nested-consumer".to_owned(),
        content_hash: "nested-source-bytes".to_owned(),
    });
    request.validate(&cancellation).unwrap();
    request.sources.last_mut().unwrap().path = "packages/APP/consumer.ts".to_owned();
    assert!(matches!(
        request.validate(&cancellation),
        Err(TypeScriptProgramError::Identity)
    ));

    template.package_context.as_mut().unwrap().directories[0].path =
        "/__rootlight_project__/packages/app/node_modules/missing/node_modules".to_owned();
    assert!(matches!(
        template.validate_template(&cancellation),
        Err(TypeScriptProgramError::Identity)
    ));
}

#[test]
fn package_context_shares_original_packet_text_lookup_output_and_member_limits() {
    let (request, result) = fixture();
    for kind in 0..4 {
        let mut changed = request.clone();
        let context = changed.package_context.as_mut().unwrap();
        match kind {
            0 => context.directories = vec![context.directories[0].clone(); 1025],
            1 => context.absent = vec![context.absent[0].clone(); 4097],
            2 => context.files = vec![context.files[0].clone(); 1025],
            _ => context.files[0].text = "x".repeat(1024 * 1024 + 1),
        }
        assert!(matches!(
            changed.validate(&Cancellation::new()),
            Err(TypeScriptProgramError::Limit)
        ));
    }
    let mut workspace = request.clone();
    for index in 0..16 {
        workspace.sources.push(TypeScriptProgramSource {
            path: format!("large{index}.ts"),
            text: "x".repeat(1024 * 1024),
            file_id: format!("large-{index}"),
            content_hash: "large".to_owned(),
        });
    }
    assert!(matches!(
        workspace.validate(&Cancellation::new()),
        Err(TypeScriptProgramError::Limit)
    ));
    let mut output = request.clone();
    output.limits.max_output_bytes = serde_json::to_vec(&result).unwrap().len() - 1;
    assert!(matches!(
        decode(&output, &result),
        Err(TypeScriptProgramError::Limit)
    ));
    let mut members = request.clone();
    members.limits.max_program_files = result.programs[0].source_files.len() - 1;
    assert!(matches!(
        decode(&members, &result),
        Err(TypeScriptProgramError::Limit)
    ));
    let cancellation = Cancellation::new();
    cancellation.cancel(CancellationReason::ClientRequest);
    assert!(matches!(
        request.validate(&cancellation),
        Err(TypeScriptProgramError::Cancelled(_))
    ));
}

#[test]
fn package_context_does_not_invent_tool_directories_without_actual_libraries() {
    use TypeScriptProgramLookupOperation as Op;
    use TypeScriptProgramLookupOutcome as Out;
    let (mut request, mut result) = fixture();
    request.libraries.clear();
    result.programs[0]
        .source_files
        .retain(|member| member.origin != TypeScriptProgramOrigin::CompilerLibrary);
    lookup(
        &request,
        &mut result,
        Op::DirectoryExists,
        "/__rootlight_tool__/lib",
        Out::NotAdmitted,
        false,
    );
    lookup(
        &request,
        &mut result,
        Op::Realpath,
        "/__rootlight_tool__",
        Out::NotAdmitted,
        false,
    );
    decode(&request, &result).unwrap();
    let mut forged = result;
    forged.lookups.last_mut().unwrap().outcome = Out::Present;
    assert!(decode(&request, &forged).is_err());
}

#[test]
fn package_context_metadata_requires_unicode_scalar_json_values() {
    let (mut request, _) = fixture();
    let file = &mut request.package_context.as_mut().unwrap().files[1];
    // JSON.parse can retain escaped lone surrogates; the Rust wire deliberately
    // refuses that metadata subset rather than silently replacing its contents.
    file.text = r#"{"name":"\ud800"}"#.to_owned();
    file.sha256 = digest(&file.text);
    assert!(matches!(
        request.validate(&Cancellation::new()),
        Err(TypeScriptProgramError::Json(_))
    ));
}

#[test]
fn package_context_global_entry_ceiling_has_a_valid_boundary_control() {
    let (mut request, _) = fixture();
    let context = request.package_context.as_mut().unwrap();
    context.files.clear();
    context.directories.clear();
    for (path, child) in [
        (ROOT.to_owned(), "branch"),
        (format!("{ROOT}/branch"), "child"),
    ] {
        let mut entries = vec![TypeScriptProgramPackageEntry {
            name: child.to_owned(),
            kind: TypeScriptProgramPackageEntryKind::Directory,
        }];
        entries.extend((0..4095).map(|index| TypeScriptProgramPackageEntry {
            name: format!("file{index:04}"),
            kind: TypeScriptProgramPackageEntryKind::File,
        }));
        let mut directory = TypeScriptProgramPackageDirectory {
            path,
            complete: true,
            entries,
            sha256: String::new(),
        };
        reseal_directory(&mut directory);
        context.directories.push(directory);
    }
    request.validate(&Cancellation::new()).unwrap();
    let mut extra = TypeScriptProgramPackageDirectory {
        path: format!("{ROOT}/branch/child"),
        complete: true,
        entries: vec![TypeScriptProgramPackageEntry {
            name: "content".to_owned(),
            kind: TypeScriptProgramPackageEntryKind::File,
        }],
        sha256: String::new(),
    };
    reseal_directory(&mut extra);
    request
        .package_context
        .as_mut()
        .unwrap()
        .directories
        .push(extra);
    assert!(matches!(
        request.validate(&Cancellation::new()),
        Err(TypeScriptProgramError::Limit)
    ));
}

#[test]
fn package_context_unknown_fields_categories_and_project_file_ids_are_wire_errors() {
    let (request, _) = fixture();
    for mutation in 0..7 {
        let mut value = serde_json::to_value(&request).unwrap();
        match mutation {
            0 => value["package_context"]["files"][0]["file_id"] = json!("forged-project-id"),
            1 => value["package_context"]["files"][0]["kind"] = json!("runtime"),
            2 => value["package_context"]["absent"][0]["kind"] = json!("symlink"),
            3 => value["package_context"]["directories"][0]["unknown"] = json!(true),
            4 => {
                value["package_context"]["directories"][0]["entries"][0]["kind"] = json!("unknown")
            }
            5 => value["package_context"]["directories"][0]["complete"] = serde_json::Value::Null,
            _ => {
                value["package_context"]
                    .as_object_mut()
                    .unwrap()
                    .remove("absent");
            }
        }
        assert!(serde_json::from_value::<TypeScriptProgramRequest>(value).is_err());
    }
}

#[test]
fn package_context_complete_empty_and_listed_uncaptured_directories_remain_distinct() {
    use TypeScriptProgramLookupOperation as Op;
    use TypeScriptProgramLookupOutcome as Out;
    let (mut request, mut result) = fixture();
    let context = request.package_context.as_mut().unwrap();
    context.files.clear();
    context.directories[0].entries.remove(0);
    reseal_directory(&mut context.directories[0]);
    context.directories[1] = TypeScriptProgramPackageDirectory {
        path: format!("{ROOT}/unavailable"),
        complete: true,
        entries: Vec::new(),
        sha256: String::new(),
    };
    reseal_directory(&mut context.directories[1]);
    result.programs[0]
        .source_files
        .retain(|member| member.origin != TypeScriptProgramOrigin::PackageContext);
    result.package_context = Some(echo(&request));
    result.lookups[3].context_digest =
        Some(result.package_context.as_ref().unwrap().sha256.clone());
    lookup(
        &request,
        &mut result,
        Op::GetDirectories,
        &format!("{ROOT}/unavailable"),
        Out::Present,
        true,
    );
    decode(&request, &result).unwrap();
    request.package_context.as_mut().unwrap().directories.pop();
    result.package_context = Some(echo(&request));
    let seal = result.package_context.as_ref().unwrap().sha256.clone();
    for row in &mut result.lookups {
        if row.origin.is_some() {
            row.context_digest = Some(seal.clone());
        }
    }
    result.lookups.last_mut().unwrap().outcome = Out::NotAdmitted;
    decode(&request, &result).unwrap();
    result.lookups.last_mut().unwrap().outcome = Out::KnownAbsent;
    assert!(decode(&request, &result).is_err());
}

#[test]
fn package_context_uses_utf16_inventory_order_and_accepts_all_declaration_suffixes() {
    let (mut request, _) = fixture();
    let context = request.package_context.as_mut().unwrap();
    context.files.clear();
    context.directories.truncate(1);
    context.directories[0].entries = ["😀", "\u{e000}", "\u{fffd}"]
        .into_iter()
        .map(|name| TypeScriptProgramPackageEntry {
            name: name.to_owned(),
            kind: TypeScriptProgramPackageEntryKind::File,
        })
        .collect();
    reseal_directory(&mut context.directories[0]);
    request.validate(&Cancellation::new()).unwrap();
    request.package_context.as_mut().unwrap().directories[0]
        .entries
        .sort_by(|a, b| a.name.cmp(&b.name));
    reseal_directory(&mut request.package_context.as_mut().unwrap().directories[0]);
    assert!(request.validate(&Cancellation::new()).is_err());
    for suffix in [".d.ts", ".d.mts", ".d.cts"] {
        let (mut request, mut result) = fixture();
        let context = request.package_context.as_mut().unwrap();
        context.files[0].path = format!("{PACKAGE}/entry{suffix}");
        context.directories[1].entries[0].name = format!("entry{suffix}");
        reseal_directory(&mut context.directories[1]);
        result.programs[0].source_files.last_mut().unwrap().path = context.files[0].path.clone();
        result.package_context = Some(echo(&request));
        result.lookups[3].context_digest =
            Some(result.package_context.as_ref().unwrap().sha256.clone());
        decode(&request, &result).unwrap();
    }
}

#[test]
fn package_context_unicode_uppercase_and_utf16_order_match_pinned_node_26() {
    assert_eq!(rootlight_unicode::NORMALIZATION_UNICODE_VERSION, (17, 0, 0));
    assert_eq!(rootlight_unicode::UPPERCASE_UNICODE_VERSION, (17, 0, 0));
    let mut hasher = Sha256::new();
    for code in 0..=0x10ffffu32 {
        if let Some(scalar) = char::from_u32(code) {
            let mut encoding = [0; 4];
            let upper = rootlight_unicode::uppercase(scalar.encode_utf8(&mut encoding));
            hasher.update(code.to_le_bytes());
            hasher.update(u32::try_from(upper.len()).unwrap().to_le_bytes());
            hasher.update(upper.as_bytes());
        }
    }
    let actual = hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    assert_eq!(
        actual,
        "ccb1adcbf4a67ce465aba7373b67630e1d5cecd92897be3217a47c8a2853ea10"
    );
    let mut names = ["\u{fffd}", "😀", "\u{e000}"];
    names.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
    assert_eq!(names, ["😀", "\u{e000}", "\u{fffd}"]);
    assert_eq!(
        rootlight_unicode::uppercase(&rootlight_unicode::normalize_nfc("e\u{301}")),
        "É"
    );
    assert_eq!(rootlight_unicode::uppercase("ı"), "I");
    assert_eq!(rootlight_unicode::uppercase("ß"), "SS");
}

#[test]
fn package_context_declaration_cannot_donate_project_property_observation_authority() {
    let (mut request, mut result) = fixture();
    request.sources[1]
        .text
        .push_str("declare const receiver: Native; receiver.build(1);");
    request.sources[2].text =
        "export interface Native { build: (value: number) => number } export const value = 1;"
            .to_owned();
    let main = &request.sources[1].text;
    let receiver = main.rfind("receiver.build").unwrap();
    let target = &request.sources[2].text;
    let declaration = target.find("build:").unwrap();
    let mut row = TypeScriptProgramPropertyBinding {
        alternatives: Vec::new(),
        source: "/__rootlight_project__/src/main.ts".to_owned(),
        access: TypeScriptProgramRange {
            start: receiver,
            end: receiver + "receiver.build".len(),
        },
        receiver: TypeScriptProgramRange {
            start: receiver,
            end: receiver + "receiver".len(),
        },
        member: TypeScriptProgramRange {
            start: receiver + "receiver.".len(),
            end: receiver + "receiver.build".len(),
        },
        name: "build".to_owned(),
        kind: TypeScriptProgramPropertyKind::PropertySignature,
        target: TypeScriptProgramPropertyTarget {
            assignment_owner: None,
            export_binding: None,
            path: "/__rootlight_project__/src/value.ts".to_owned(),
            declaration: TypeScriptProgramRange {
                start: declaration,
                end: declaration + "build: (value: number) => number".len(),
            },
            name: TypeScriptProgramRange {
                start: declaration,
                end: declaration + "build".len(),
            },
        },
    };
    result.programs[0]
        .effective_options
        .insert("noEmit".to_owned(), json!(true));
    result.programs[0].property_bindings = Some(vec![row.clone()]);
    decode(&request, &result).unwrap();
    let context = &request.package_context.as_ref().unwrap().files[0];
    let declaration = context.text.find("build:").unwrap();
    row.target.path = context.path.clone();
    row.target.declaration = TypeScriptProgramRange {
        start: declaration,
        end: declaration + "build: (value: number) => number".len(),
    };
    row.target.name = TypeScriptProgramRange {
        start: declaration,
        end: declaration + "build".len(),
    };
    result.programs[0].property_bindings = Some(vec![row]);
    assert!(matches!(
        decode(&request, &result),
        Err(TypeScriptProgramError::Source)
    ));
}

#[test]
fn listed_file_occupancy_is_versioned_and_cannot_witness_a_body_or_realpath() {
    use TypeScriptProgramLookupOperation as Op;
    use TypeScriptProgramLookupOutcome as Outcome;

    let (mut request, mut result) = fixture();
    let runtime = format!("{PACKAGE}/runtime.js");
    let context = request.package_context.as_mut().unwrap();
    context.schema = TYPESCRIPT_PROGRAM_PACKAGE_CONTEXT_OCCUPANCY_SCHEMA.to_owned();
    result.package_context = Some(echo(&request));
    result.lookups[3].context_digest =
        Some(result.package_context.as_ref().unwrap().sha256.clone());
    let start = result.lookups.len();
    for (operation, outcome) in [
        (Op::FileExists, Outcome::Present),
        (Op::DirectoryExists, Outcome::KnownAbsent),
        (Op::ReadFile, Outcome::NotAdmitted),
        (Op::Realpath, Outcome::NotAdmitted),
        (Op::GetDirectories, Outcome::NotAdmitted),
        (Op::ReadDirectory, Outcome::NotAdmitted),
    ] {
        lookup(&request, &mut result, operation, &runtime, outcome, true);
    }
    lookup(
        &request,
        &mut result,
        Op::ReadFile,
        DECLARATION,
        Outcome::Present,
        true,
    );
    lookup(
        &request,
        &mut result,
        Op::DirectoryExists,
        "/__rootlight_project__/node_modules/unavailable",
        Outcome::NotAdmitted,
        true,
    );
    assert!(decode(&request, &result).is_ok());
    for (position, invalid) in [
        (start, Outcome::KnownAbsent),
        (start + 1, Outcome::Present),
        (start + 2, Outcome::Present),
        (start + 3, Outcome::Present),
        (start + 4, Outcome::KnownAbsent),
        (start + 7, Outcome::Present),
    ] {
        let mut forged = result.clone();
        forged.lookups[position].outcome = invalid;
        assert!(matches!(
            decode(&request, &forged),
            Err(TypeScriptProgramError::Lookup)
        ));
    }
    for position in [start, start + 6] {
        let mut forged = result.clone();
        forged.lookups[position].sha256 = None;
        forged.lookups[position].content_hash = Some("unverified-body".to_owned());
        assert!(matches!(
            decode(&request, &forged),
            Err(TypeScriptProgramError::Lookup)
        ));
    }
    let mut forged = result.clone();
    forged.lookups[start].origin = None;
    assert!(matches!(
        decode(&request, &forged),
        Err(TypeScriptProgramError::Lookup)
    ));
    let mut forged = result.clone();
    forged.lookups[start].context_digest = Some("f".repeat(64));
    assert!(matches!(
        decode(&request, &forged),
        Err(TypeScriptProgramError::Lookup)
    ));
    let mut forged = result.clone();
    let mut member = forged.programs[0].source_files.last().unwrap().clone();
    member.path.clone_from(&runtime);
    forged.programs[0].source_files.push(member);
    assert!(decode(&request, &forged).is_err());

    request.package_context.as_mut().unwrap().schema =
        TYPESCRIPT_PROGRAM_PACKAGE_CONTEXT_SCHEMA.to_owned();
    result.package_context = Some(echo(&request));
    let seal = &result.package_context.as_ref().unwrap().sha256;
    for row in &mut result.lookups {
        if row.origin == Some(TypeScriptProgramLookupOrigin::PackageContext) {
            row.context_digest = Some(seal.clone());
        }
    }
    assert!(matches!(
        decode(&request, &result),
        Err(TypeScriptProgramError::Lookup)
    ));
    for row in &mut result.lookups[start..start + 6] {
        row.outcome = Outcome::NotAdmitted;
    }
    assert!(decode(&request, &result).is_ok());
}

#[test]
fn virtual_realpaths_are_exact_optional_witnesses_and_cannot_admit_file_bytes() {
    use TypeScriptProgramLookupOperation as Op;
    use TypeScriptProgramLookupOutcome as Outcome;

    let (mut request, mut result) = fixture();
    let runtime = format!("{PACKAGE}/runtime.js");
    let unwitnessed = format!("{PACKAGE}/unwitnessed.js");
    let context = request.package_context.as_mut().unwrap();
    context.schema = TYPESCRIPT_PROGRAM_PACKAGE_CONTEXT_OCCUPANCY_SCHEMA.to_owned();
    context.virtual_realpaths = Some(vec![runtime.clone()]);
    let directory = context
        .directories
        .iter_mut()
        .find(|row| row.path == PACKAGE)
        .unwrap();
    directory.entries.push(TypeScriptProgramPackageEntry {
        name: "unwitnessed.js".to_owned(),
        kind: TypeScriptProgramPackageEntryKind::File,
    });
    reseal_directory(directory);
    let inventory = echo(&request);
    assert_eq!(
        inventory.sha256,
        "a976912b9dcf8e3e0adb3510e3aa9701336821abd30aba5e2ff58257738b0261"
    );
    result.lookups[3].context_digest = Some(inventory.sha256.clone());
    result.package_context = Some(inventory);
    let start = result.lookups.len();
    for (operation, path, outcome) in [
        (Op::Realpath, runtime.as_str(), Outcome::Present),
        (Op::Realpath, unwitnessed.as_str(), Outcome::NotAdmitted),
        (Op::ReadFile, runtime.as_str(), Outcome::NotAdmitted),
        (Op::Realpath, DECLARATION, Outcome::Present),
    ] {
        lookup(&request, &mut result, operation, path, outcome, true);
    }
    assert!(decode(&request, &result).is_ok());
    for index in [start + 1, start + 2] {
        let mut forged = result.clone();
        forged.lookups[index].outcome = Outcome::Present;
        assert!(matches!(
            decode(&request, &forged),
            Err(TypeScriptProgramError::Lookup)
        ));
    }
    let mut forged = result.clone();
    forged.lookups[start].content_hash = Some("forged-body".to_owned());
    assert!(matches!(
        decode(&request, &forged),
        Err(TypeScriptProgramError::Lookup)
    ));
    let mut forged = result.clone();
    forged.package_context.as_mut().unwrap().virtual_realpaths = None;
    assert!(decode(&request, &forged).is_err());

    for paths in [
        vec![runtime.clone(), runtime.clone()],
        vec![unwitnessed.clone(), runtime.clone()],
        vec![PACKAGE.to_owned()],
        vec![format!("{PACKAGE}/RUNTIME.js")],
        vec![format!("{PACKAGE}/unlisted.js")],
    ] {
        let mut forged = request.clone();
        forged.package_context.as_mut().unwrap().virtual_realpaths = Some(paths);
        assert!(forged.validate(&Cancellation::new()).is_err());
    }
    let mut null = serde_json::to_value(&request).unwrap();
    null["package_context"]["virtual_realpaths"] = serde_json::Value::Null;
    assert!(serde_json::from_value::<TypeScriptProgramRequest>(null).is_err());
    let context = request.package_context.as_mut().unwrap();
    context.schema = TYPESCRIPT_PROGRAM_PACKAGE_CONTEXT_SCHEMA.to_owned();
    context.virtual_realpaths = Some(Vec::new());
    assert!(matches!(
        request.validate(&Cancellation::new()),
        Err(TypeScriptProgramError::Schema)
    ));
}

fn package_global_call_fixture() -> (TypeScriptProgramRequest, TypeScriptProgramResult) {
    use TypeScriptProgramLookupOperation as Op;
    use TypeScriptProgramLookupOutcome as Out;

    let (mut request, mut result) = fixture();
    let caller = &mut request.sources[1];
    let outer = r#"test/* comment */(test("nested"))"#;
    let inner = r#"test("nested")"#;
    caller.text.push_str("\n/* \u{03bb}\u{1f600} */ ");
    caller.text.push_str(outer);
    let calls = [outer, inner].map(|written| {
        let start = caller.text.find(written).unwrap();
        TypeScriptProgramRange {
            start,
            end: start + written.len(),
        }
    });
    let declaration = "test: (name: string) => void";
    let text = format!("export {{}};\ndeclare global {{ const {declaration}; }}\n");
    let start = text.find(declaration).unwrap();
    let file = &mut request.package_context.as_mut().unwrap().files[0];
    file.sha256 = digest(&text);
    file.text = text;
    result.programs[0].source_files.last_mut().unwrap().sha256 = Some(file.sha256.clone());
    result.package_context = Some(echo(&request));
    result.lookups[3].context_digest =
        Some(result.package_context.as_ref().unwrap().sha256.clone());
    lookup(
        &request,
        &mut result,
        Op::ReadFile,
        DECLARATION,
        Out::Present,
        true,
    );
    let program = &mut result.programs[0];
    program.configuration_lookup_end = Some(1);
    program.package_global_calls = Some(
        calls
            .into_iter()
            .map(|call| TypeScriptProgramPackageGlobalCall {
                source: "/__rootlight_project__/src/main.ts".to_owned(),
                call,
                callee: TypeScriptProgramRange {
                    start: call.start,
                    end: call.start + 4,
                },
                name: "test".to_owned(),
                target: TypeScriptProgramPackageGlobalCallTarget {
                    path: DECLARATION.to_owned(),
                    declaration: TypeScriptProgramRange {
                        start,
                        end: start + declaration.len(),
                    },
                    name: TypeScriptProgramRange {
                        start,
                        end: start + 4,
                    },
                },
            })
            .collect(),
    );
    (request, result)
}

#[test]
fn package_global_calls_accept_exact_nested_call_spans_and_compatible_absence() {
    let (request, result) = package_global_call_fixture();
    assert_eq!(decode(&request, &result).unwrap(), result);
    let rows = result.programs[0].package_global_calls.as_ref().unwrap();
    assert!(rows[0].call.end > rows[1].callee.end);
    let text = &request.sources[1].text;
    assert_ne!(
        rows[0].callee.start,
        text[..rows[0].callee.start].encode_utf16().count()
    );
    let mut absent = result;
    absent.programs[0].package_global_calls = None;
    let encoded = serde_json::to_value(&absent).unwrap();
    assert!(encoded["programs"][0].get("package_global_calls").is_none());
    assert_eq!(decode(&request, &absent).unwrap(), absent);
    let (legacy, mut empty) = super::fixture();
    empty.programs[0].package_global_calls = Some(Vec::new());
    assert_eq!(decode(&legacy, &empty).unwrap(), empty);
}

#[test]
fn package_global_calls_refuse_wrong_sources_names_and_spans() {
    let (request, result) = package_global_call_fixture();
    for mutate in [
        |row: &mut TypeScriptProgramPackageGlobalCall| row.source = DECLARATION.to_owned(),
        |row: &mut TypeScriptProgramPackageGlobalCall| row.target.path = row.source.clone(),
        |row: &mut TypeScriptProgramPackageGlobalCall| row.call.start -= 1,
        |row: &mut TypeScriptProgramPackageGlobalCall| row.call.end = row.callee.end,
        |row: &mut TypeScriptProgramPackageGlobalCall| row.call.end += 2,
        |row: &mut TypeScriptProgramPackageGlobalCall| {
            row.callee = TypeScriptProgramRange { start: 3, end: 5 }
        },
        |row: &mut TypeScriptProgramPackageGlobalCall| row.name = "other".to_owned(),
        |row: &mut TypeScriptProgramPackageGlobalCall| row.target.name.end -= 1,
        |row: &mut TypeScriptProgramPackageGlobalCall| row.target.declaration = row.target.name,
        |row: &mut TypeScriptProgramPackageGlobalCall| row.target.declaration.start -= 1,
    ] {
        let mut changed = result.clone();
        mutate(&mut changed.programs[0].package_global_calls.as_mut().unwrap()[0]);
        assert!(matches!(
            decode(&request, &changed),
            Err(TypeScriptProgramError::Source)
        ));
    }

    for separator in ["?.", ".", "="] {
        let mut changed = request.clone();
        let row = &result.programs[0].package_global_calls.as_ref().unwrap()[0];
        let text = &mut changed.sources[1].text;
        let suffix_start = row.callee.end;
        let current = "/* comment */";
        let replacement = format!("{separator:<width$}", width = current.len());
        text.replace_range(suffix_start..suffix_start + current.len(), &replacement);
        assert!(matches!(
            decode(&changed, &result),
            Err(TypeScriptProgramError::Source)
        ));
    }
}

#[test]
fn package_global_calls_require_current_program_members_reads_and_package_seals() {
    use TypeScriptProgramLookupOperation as Op;

    let (request, result) = package_global_call_fixture();
    let mut missing = result.clone();
    missing.programs[0]
        .source_files
        .retain(|member| member.path != DECLARATION);
    assert!(matches!(
        decode(&request, &missing),
        Err(TypeScriptProgramError::Identity)
    ));
    let mut not_member = result.clone();
    not_member.programs[0]
        .package_global_calls
        .as_mut()
        .unwrap()[0]
        .source = "/__rootlight_project__/tsconfig.json".to_owned();
    assert!(matches!(
        decode(&request, &not_member),
        Err(TypeScriptProgramError::Identity)
    ));
    let mut target_seal = result.clone();
    target_seal.programs[0]
        .source_files
        .last_mut()
        .unwrap()
        .sha256 = Some("ac".repeat(32));
    assert!(matches!(
        decode(&request, &target_seal),
        Err(TypeScriptProgramError::Identity)
    ));
    let mut lookup_seal = result.clone();
    lookup_seal.lookups.last_mut().unwrap().sha256 = Some("ac".repeat(32));
    assert!(matches!(
        decode(&request, &lookup_seal),
        Err(TypeScriptProgramError::Lookup)
    ));

    for index in [0, 1, result.lookups.len() - 1] {
        let mut missing = result.clone();
        missing.lookups[index].operation = Op::FileExists;
        assert!(matches!(
            decode(&request, &missing),
            Err(TypeScriptProgramError::Lookup)
        ));
    }
    let mut no_queue_boundary = result.clone();
    no_queue_boundary.programs[0].configuration_lookup_end = None;
    assert!(matches!(
        decode(&request, &no_queue_boundary),
        Err(TypeScriptProgramError::Lookup)
    ));

    let mut different_request = request.clone();
    let mut another = request.profiles[0].clone();
    another.id = "another".to_owned();
    different_request.profiles.push(another);
    let mut different = result;
    let mut another = different.programs[0].clone();
    another.id = "another".to_owned();
    another.package_global_calls = None;
    another.imports.clear();
    another.configuration_lookup_end = None;
    another.lookup_start = another.lookup_end - 1;
    different.programs[0].lookup_end = another.lookup_start;
    different.programs.push(another);
    assert!(matches!(
        decode(&different_request, &different),
        Err(TypeScriptProgramError::Lookup)
    ));
}

#[test]
fn package_global_calls_admit_the_complete_maximum_program_queue() {
    let (mut request, mut result) = package_global_call_fixture();
    request.limits.max_output_bytes = TYPESCRIPT_PROGRAM_MAX_OUTPUT_BYTES;
    let caller = &mut request.sources[1].text;
    caller.push_str(";\n");
    let rows = result.programs[0].package_global_calls.as_mut().unwrap();
    let prototype = rows[0].clone();
    let written = r#"test("bounded")"#;
    for _ in rows.len()..8192 {
        let start = caller.len();
        caller.push_str(written);
        caller.push_str(";\n");
        rows.push(TypeScriptProgramPackageGlobalCall {
            call: TypeScriptProgramRange {
                start,
                end: start + written.len(),
            },
            callee: TypeScriptProgramRange {
                start,
                end: start + 4,
            },
            ..prototype.clone()
        });
    }
    assert_eq!(rows.len(), 8192);
    assert_eq!(decode(&request, &result).unwrap(), result);
}

#[test]
fn package_global_calls_enforce_queue_bounds_and_strict_optional_wire() {
    let (mut request, result) = package_global_call_fixture();
    let mut duplicate = result.clone();
    let rows = duplicate.programs[0].package_global_calls.as_mut().unwrap();
    rows.insert(1, rows[0].clone());
    assert!(matches!(
        decode(&request, &duplicate),
        Err(TypeScriptProgramError::Identity)
    ));
    let mut unordered = result.clone();
    unordered.programs[0]
        .package_global_calls
        .as_mut()
        .unwrap()
        .reverse();
    assert!(matches!(
        decode(&request, &unordered),
        Err(TypeScriptProgramError::Identity)
    ));
    let mut oversized = result.clone();
    let rows = oversized.programs[0].package_global_calls.as_mut().unwrap();
    rows.resize(8193, rows[0].clone());
    request.limits.max_output_bytes = TYPESCRIPT_PROGRAM_MAX_OUTPUT_BYTES;
    assert!(matches!(
        decode(&request, &oversized),
        Err(TypeScriptProgramError::Limit)
    ));

    for field in ["null", "unknown"] {
        let mut packet = serde_json::to_value(&result).unwrap();
        let rows = &mut packet["programs"][0]["package_global_calls"];
        if field == "null" {
            *rows = serde_json::Value::Null;
        } else {
            rows[0]["target"]["forged"] = json!(true);
        }
        let bytes = serde_json::to_vec(&packet).unwrap();
        assert!(matches!(
            decode_typescript_program_result(&request, &bytes, &Cancellation::new()),
            Err(TypeScriptProgramError::Json(_))
        ));
    }
    let cancelled = Cancellation::new();
    cancelled.cancel(CancellationReason::ClientRequest);
    let bytes = serde_json::to_vec(&result).unwrap();
    assert!(matches!(
        decode_typescript_program_result(&request, &bytes, &cancelled),
        Err(TypeScriptProgramError::Cancelled(_))
    ));
}
