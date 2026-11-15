//! JSX observations bind decoded source ranges to the current captured program.
//! These controls preserve legacy absence and physical identity without treating
//! a compiler observation as a native or selected-program semantic certificate.

use super::*;

const MAIN: &str = "/__rootlight_project__/src/main.tsx";
const TARGET: &str = "/__rootlight_project__/src/jsx.d.ts";

fn range(text: &str, part: &str) -> TypeScriptProgramRange {
    let start = text.find(part).unwrap();
    TypeScriptProgramRange {
        start,
        end: start + part.len(),
    }
}

fn fixture() -> (TypeScriptProgramRequest, TypeScriptProgramResult) {
    let (mut request, mut result) = super::fixture();
    let source =
        "\u{feff}/* 😀 */ const Foo = () => null;\nconst one = < Foo />; const two = <div></div>;";
    let target = "declare namespace JSX { interface IntrinsicElements { div: unknown; input: unknown; button: unknown; } }";
    request.sources[0].text = "{\"files\":[\"src/main.tsx\",\"src/jsx.d.ts\"]}".to_owned();
    request.sources[1].path = "src/main.tsx".to_owned();
    request.sources[1].text = source.to_owned();
    request.sources[2].path = "src/jsx.d.ts".to_owned();
    request.sources[2].text = target.to_owned();
    result.lookups[1].path = MAIN.to_owned();
    result.lookups[2].path = TARGET.to_owned();
    let program = &mut result.programs[0];
    program.imports.clear();
    program.root_files = vec![MAIN.to_owned(), TARGET.to_owned()];
    program.source_files[0].path = MAIN.to_owned();
    program.source_files[1].path = TARGET.to_owned();
    program.effective_options.insert("jsx".to_owned(), json!(1));
    program
        .effective_options
        .insert("noEmit".to_owned(), json!(true));
    let component = range(source, "< Foo />");
    let intrinsic = range(source, "<div></div>");
    program.jsx_bindings = Some(vec![
        TypeScriptProgramJsxBinding {
            source: MAIN.to_owned(),
            element: component,
            tag: TypeScriptProgramRange {
                start: component.start + 2,
                end: component.start + 5,
            },
            kind: TypeScriptProgramJsxKind::Component,
            name: "Foo".to_owned(),
            target: TypeScriptProgramJsxTarget {
                path: MAIN.to_owned(),
                declaration: range(source, "Foo = () => null"),
                name: range(source, "Foo"),
            },
        },
        TypeScriptProgramJsxBinding {
            source: MAIN.to_owned(),
            element: intrinsic,
            tag: TypeScriptProgramRange {
                start: intrinsic.start + 1,
                end: intrinsic.start + 4,
            },
            kind: TypeScriptProgramJsxKind::Intrinsic,
            name: "div".to_owned(),
            target: TypeScriptProgramJsxTarget {
                path: TARGET.to_owned(),
                declaration: range(target, "div: unknown"),
                name: range(target, "div"),
            },
        },
    ]);
    (request, result)
}

#[test]
fn jsx_observations_preserve_legacy_absence_empty_capture_and_decoded_utf8_offsets() {
    let (request, result) = fixture();
    let retained = decode(&request, &result).unwrap();
    assert_eq!(retained, result);
    assert_eq!(
        retained.programs[0].source_files[0].content_hash,
        "b3_physical_utf16_main"
    );
    assert_eq!(
        request.sources[1].file_id,
        retained.programs[0].source_files[0]
            .file_id
            .as_ref()
            .unwrap()
            .as_str()
    );
    let tag = &retained.programs[0].jsx_bindings.as_ref().unwrap()[0];
    assert_ne!(
        tag.tag.start,
        request.sources[1].text[..tag.tag.start]
            .encode_utf16()
            .count(),
        "wire offsets count decoded UTF-8 bytes, not UTF-16 code units"
    );
    let mut empty = result.clone();
    empty.programs[0].jsx_bindings = Some(Vec::new());
    assert_eq!(decode(&request, &empty).unwrap(), empty);
    empty.programs[0].jsx_bindings = None;
    let mut legacy = serde_json::to_value(&empty).unwrap();
    assert!(legacy["programs"][0].get("jsx_bindings").is_none());
    legacy["programs"][0]
        .as_object_mut()
        .unwrap()
        .remove("jsx_bindings");
    let decoded = decode_typescript_program_result(
        &request,
        &serde_json::to_vec(&legacy).unwrap(),
        &Cancellation::new(),
    )
    .unwrap();
    assert_eq!(decoded.programs[0].jsx_bindings, None);
}

#[test]
fn jsx_observations_refuse_malformed_spelling_ranges_categories_and_closing_names() {
    let (request, result) = fixture();
    for mutate in [
        |binding: &mut TypeScriptProgramJsxBinding| binding.element.end = usize::MAX,
        |binding: &mut TypeScriptProgramJsxBinding| binding.element = binding.tag,
        |binding: &mut TypeScriptProgramJsxBinding| binding.tag.end += 1,
        |binding: &mut TypeScriptProgramJsxBinding| binding.tag.start = 1,
        |binding: &mut TypeScriptProgramJsxBinding| {
            binding.target.declaration = binding.target.name
        },
        |binding: &mut TypeScriptProgramJsxBinding| binding.target.name.end += 1,
        |binding: &mut TypeScriptProgramJsxBinding| binding.name = "Other".to_owned(),
        |binding: &mut TypeScriptProgramJsxBinding| binding.name.push('\0'),
        |binding: &mut TypeScriptProgramJsxBinding| binding.name = "Foo.Bar".to_owned(),
        |binding: &mut TypeScriptProgramJsxBinding| binding.name = "foo:bar".to_owned(),
        |binding: &mut TypeScriptProgramJsxBinding| binding.name = "\\u0046oo".to_owned(),
        |binding: &mut TypeScriptProgramJsxBinding| binding.name = "F".repeat(257),
        |binding: &mut TypeScriptProgramJsxBinding| {
            binding.kind = TypeScriptProgramJsxKind::Intrinsic
        },
    ] {
        let mut changed = result.clone();
        mutate(&mut changed.programs[0].jsx_bindings.as_mut().unwrap()[0]);
        assert!(decode(&request, &changed).is_err());
    }
    let mut changed = result.clone();
    let intrinsic = &mut changed.programs[0].jsx_bindings.as_mut().unwrap()[1];
    intrinsic.kind = TypeScriptProgramJsxKind::Component;
    assert!(decode(&request, &changed).is_err());
    let mut closing = result.clone();
    let intrinsic = &mut closing.programs[0].jsx_bindings.as_mut().unwrap()[1];
    intrinsic.tag.start = intrinsic.element.end - 4;
    intrinsic.tag.end = intrinsic.element.end - 1;
    assert_eq!(
        &request.sources[1].text[intrinsic.tag.start..intrinsic.tag.end],
        "div"
    );
    assert!(
        decode(&request, &closing).is_err(),
        "an exact closing spelling cannot replace the opening NAME"
    );
    let mut split_scalar = result;
    split_scalar.programs[0].jsx_bindings.as_mut().unwrap()[0]
        .element
        .start = 1;
    assert!(
        decode(&request, &split_scalar).is_err(),
        "ranges cannot split the UTF-8 BOM scalar"
    );
}

#[test]
fn jsx_observations_refuse_foreign_members_library_targets_duplicate_sites_and_cross_file_components()
 {
    let (request, result) = fixture();
    let mut duplicate = result.clone();
    let rows = duplicate.programs[0].jsx_bindings.as_mut().unwrap();
    rows.push(rows[0].clone());
    assert!(matches!(
        decode(&request, &duplicate),
        Err(TypeScriptProgramError::Identity)
    ));
    let mut conflicting_tag = result.clone();
    let mut duplicate = conflicting_tag.programs[0].jsx_bindings.as_ref().unwrap()[0].clone();
    duplicate.element.start -= 1;
    conflicting_tag.programs[0]
        .jsx_bindings
        .as_mut()
        .unwrap()
        .push(duplicate);
    assert!(matches!(
        decode(&request, &conflicting_tag),
        Err(TypeScriptProgramError::Identity)
    ));
    let mut missing_member = result.clone();
    missing_member.programs[0]
        .root_files
        .retain(|path| path != TARGET);
    missing_member.programs[0]
        .source_files
        .retain(|file| file.path != TARGET);
    assert!(matches!(
        decode(&request, &missing_member),
        Err(TypeScriptProgramError::Identity)
    ));
    let mut wrong_hash = result.clone();
    wrong_hash.programs[0].source_files[0].content_hash = "foreign".to_owned();
    assert!(decode(&request, &wrong_hash).is_err());
    let mut library_request = request.clone();
    library_request.libraries[0].text = "interface Intrinsic { div: unknown }".to_owned();
    let mut library_result = result.clone();
    let binding = &mut library_result.programs[0].jsx_bindings.as_mut().unwrap()[1];
    binding.target.path = "/__rootlight_tool__/lib/lib.es5.d.ts".to_owned();
    binding.target.declaration = range(&library_request.libraries[0].text, "div: unknown");
    binding.target.name = range(&library_request.libraries[0].text, "div");
    assert!(matches!(
        decode(&library_request, &library_result),
        Err(TypeScriptProgramError::Source)
    ));
    let mut library_source = result.clone();
    library_source.programs[0].jsx_bindings.as_mut().unwrap()[0].source =
        "/__rootlight_tool__/lib/lib.es5.d.ts".to_owned();
    assert!(matches!(
        decode(&request, &library_source),
        Err(TypeScriptProgramError::Source)
    ));
    let mut foreign_request = request;
    foreign_request.sources[2]
        .text
        .push_str(" const Foo = () => null;");
    let mut foreign_result = result;
    let binding = &mut foreign_result.programs[0].jsx_bindings.as_mut().unwrap()[0];
    binding.target.path = TARGET.to_owned();
    binding.target.declaration = range(&foreign_request.sources[2].text, "Foo = () => null");
    binding.target.name = range(&foreign_request.sources[2].text, "Foo");
    assert!(matches!(
        decode(&foreign_request, &foreign_result),
        Err(TypeScriptProgramError::Source)
    ));
}

#[test]
fn jsx_observations_allow_unset_or_preserve_with_no_emit_and_retain_compiler_errors() {
    let (request, result) = fixture();
    for (option, replacement) in [
        ("jsx", Some(json!(2))),
        ("jsx", Some(json!("preserve"))),
        ("jsx", Some(json!(false))),
        ("jsx", Some(json!(null))),
        ("jsx", Some(json!(0))),
        ("noEmit", Some(json!(false))),
        ("noEmit", None),
    ] {
        let mut changed = result.clone();
        if let Some(value) = replacement {
            changed.programs[0]
                .effective_options
                .insert(option.to_owned(), value);
        } else {
            changed.programs[0].effective_options.remove(option);
        }
        assert!(matches!(
            decode(&request, &changed),
            Err(TypeScriptProgramError::Identity)
        ));
        changed.programs[0].jsx_bindings = Some(Vec::new());
        decode(&request, &changed).unwrap();
        changed.programs[0].jsx_bindings = None;
        decode(&request, &changed).unwrap();
    }
    let mut unset = result;
    unset.programs[0].effective_options.remove("jsx");
    unset.programs[0]
        .diagnostics
        .push(TypeScriptProgramDiagnostic {
            code: 17004,
            category: "error".to_owned(),
            message: "Cannot use JSX unless the '--jsx' flag is provided.".to_owned(),
        });
    let captured = decode(&request, &unset).unwrap();
    assert_eq!(
        captured.programs[0].diagnostics,
        unset.programs[0].diagnostics
    );
    assert_eq!(captured.programs[0].jsx_bindings.as_ref().unwrap().len(), 2);
}

#[test]
fn jsx_observations_obey_exact_driver_quota_and_cancellation() {
    let (mut request, mut result) = fixture();
    request.limits.max_output_bytes = TYPESCRIPT_PROGRAM_MAX_OUTPUT_BYTES;
    request.sources[1].text = "<div/>".repeat(4096);
    let template = result.programs[0].jsx_bindings.as_ref().unwrap()[1].clone();
    let rows = (0..4096)
        .map(|index| {
            let start = index * 6;
            TypeScriptProgramJsxBinding {
                element: TypeScriptProgramRange {
                    start,
                    end: start + 6,
                },
                tag: TypeScriptProgramRange {
                    start: start + 1,
                    end: start + 4,
                },
                ..template.clone()
            }
        })
        .collect::<Vec<_>>();
    result.programs[0].jsx_bindings = Some(rows);
    assert_eq!(
        decode(&request, &result).unwrap().programs[0]
            .jsx_bindings
            .as_ref()
            .unwrap()
            .len(),
        4096
    );
    request.sources[1].text.push_str("<div/>");
    result.programs[0]
        .jsx_bindings
        .as_mut()
        .unwrap()
        .push(TypeScriptProgramJsxBinding {
            element: TypeScriptProgramRange {
                start: 4096 * 6,
                end: 4097 * 6,
            },
            tag: TypeScriptProgramRange {
                start: 4096 * 6 + 1,
                end: 4096 * 6 + 4,
            },
            ..template
        });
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
