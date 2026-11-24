//! Vue template transport requires bounded, current Program geometry.

use super::*;

const ROOT: &str = "/__rootlight_project__/";
const SITE: &str = "src/main.ts";
const ENTRY: &str = "src/value.ts";
const RUNTIME: &str = "src/runtime.js";
const COMPILER: &str = "src/compiler.ts";

fn range(text: &str, token: &str) -> TypeScriptProgramRange {
    let start = text.find(token).unwrap();
    TypeScriptProgramRange {
        start,
        end: start + token.len(),
    }
}

fn fixture(
    body: &str,
    quote: char,
) -> (
    TypeScriptProgramRequest,
    TypeScriptProgramResult,
    TypeScriptProgramVueTemplateWitness,
) {
    let (mut request, mut result) = super::fixture();
    let literal = format!("{quote}{body}{quote}");
    let construction = format!("new Platform({{ data: {{}}, template: {literal} }})");
    let caller = format!("/*λ😀*/ const view = {construction};");
    let inputs = [
        (SITE, caller.as_str()),
        (ENTRY, "export default Platform"),
        (
            RUNTIME,
            "Platform.prototype.$mount = function() { return install() }",
        ),
        (COMPILER, "compileToFunctions"),
    ];
    result.lookups.truncate(1);
    let program = &mut result.programs[0];
    program.imports.clear();
    program
        .source_files
        .retain(|file| file.origin == TypeScriptProgramOrigin::CompilerLibrary);
    for (path, text) in inputs {
        let file_id = format!("file-{}", path.rsplit('/').next().unwrap());
        let hash = rootlight_ids::content_hash(text.as_bytes()).to_string();
        let source = TypeScriptProgramSource {
            path: path.to_owned(),
            text: text.to_owned(),
            file_id: file_id.clone(),
            content_hash: hash.clone(),
        };
        if let Some(existing) = request
            .sources
            .iter_mut()
            .find(|existing| existing.path == path)
        {
            *existing = source;
        } else {
            request.sources.push(source);
        }
        let path = format!("{ROOT}{path}");
        program.source_files.push(TypeScriptProgramMember {
            path: path.clone(),
            origin: TypeScriptProgramOrigin::Project,
            file_id: Some(file_id),
            content_hash: hash.clone(),
            sha256: None,
        });
        result.lookups.push(TypeScriptProgramLookup {
            path,
            operation: TypeScriptProgramLookupOperation::ReadFile,
            outcome: TypeScriptProgramLookupOutcome::Present,
            content_hash: Some(hash),
            origin: None,
            context_digest: None,
            sha256: None,
        });
    }
    program.configuration_lookup_end = Some(1);
    program.lookup_end = result.lookups.len();
    let literal_span = range(&caller, &literal);
    let endpoint = |path: &str, text: &str| TypeScriptProgramVueTemplateEndpoint {
        path: format!("{ROOT}{path}"),
        span: TypeScriptProgramRange {
            start: 0,
            end: text.len(),
        },
    };
    let witness = TypeScriptProgramVueTemplateWitness {
        source: format!("{ROOT}{SITE}"),
        construction: range(&caller, &construction),
        callee: range(&caller, "Platform"),
        property: range(&caller, "template"),
        literal: literal_span,
        interior: TypeScriptProgramRange {
            start: literal_span.start + 1,
            end: literal_span.end - 1,
        },
        entry: endpoint(ENTRY, inputs[1].1),
        runtime_installer: endpoint(RUNTIME, inputs[2].1),
        compiler: endpoint(COMPILER, inputs[3].1),
    };
    request.validate(&Cancellation::new()).unwrap();
    assert_eq!(super::decode(&request, &result).unwrap(), result);
    (request, result, witness)
}

fn decode_packet(
    request: &TypeScriptProgramRequest,
    result: &TypeScriptProgramResult,
    rows: serde_json::Value,
    interned: bool,
) -> Result<TypeScriptProgramResult, TypeScriptProgramError> {
    let mut request = request.clone();
    let mut packet = serde_json::to_value(result).unwrap();
    packet["programs"][0]["vue_template_witnesses"] = rows;
    if interned {
        request.lookup_encoding = Some(TypeScriptProgramLookupEncoding::Interned);
        packet["lookup_encoding"] = json!("interned");
        packet["lookup_rows"] = serde_json::to_value(&result.lookups).unwrap();
        packet["lookups"] = json!((0..result.lookups.len()).collect::<Vec<_>>());
    }
    decode_typescript_program_result(
        &request,
        &serde_json::to_vec(&packet).unwrap(),
        &Cancellation::new(),
    )
}

#[test]
fn vue_template_old_literal_and_interned_bytes() {
    let cancellation = Cancellation::new();
    let (mut request, expected) = super::fixture();
    let literal = serde_json::to_vec(&expected).unwrap();
    let root = serde_json::from_slice::<serde_json::Value>(&literal).unwrap();
    assert!(root["programs"][0].get("vue_template_witnesses").is_none());
    let round_trip = decode_typescript_program_result(&request, &literal, &cancellation).unwrap();
    assert_eq!(serde_json::to_vec(&round_trip).unwrap(), literal);
    let mut packet = root;
    let rows = packet["lookups"].clone();
    packet["lookup_encoding"] = json!("interned");
    packet["lookup_rows"] = rows;
    packet["lookups"] = json!([0, 1, 2, 3]);
    request.lookup_encoding = Some(TypeScriptProgramLookupEncoding::Interned);
    let interned = serde_json::to_vec(&packet).unwrap();
    let normalized = decode_typescript_program_result(&request, &interned, &cancellation).unwrap();
    assert_eq!(serde_json::to_vec(&normalized).unwrap(), literal);
    println!(
        "vue-predecessor-wire {} {}",
        rootlight_ids::content_hash(&literal),
        rootlight_ids::content_hash(&interned)
    );
}

#[test]
fn vue_template_current_witness_round_trips_both_encodings() {
    for (quote, body) in [
        ('\'', "<div v-for=\"item in rows\">{{ λ }}</div>"),
        ('"', "<div v-for='item in rows'>😀</div>"),
    ] {
        let (request, result, witness) = fixture(body, quote);
        for interned in [false, true] {
            let decoded = decode_packet(&request, &result, json!([&witness]), interned).unwrap();
            assert_eq!(
                decoded.programs[0].vue_template_witnesses.as_deref(),
                Some(std::slice::from_ref(&witness))
            );
        }
    }
}

#[test]
fn vue_template_refuses_wrong_sources_origin_duplicate_and_wrong_program_reads() {
    let (request, result, witness) = fixture("<div>λ</div>", '\'');
    for field in ["entry", "runtime_installer", "compiler"] {
        let mut foreign = serde_json::to_value(&witness).unwrap();
        foreign[field]["path"] = json!("/__rootlight_tool__/lib/lib.es5.d.ts");
        assert!(matches!(
            decode_packet(&request, &result, json!([foreign]), false),
            Err(TypeScriptProgramError::Source)
        ));
    }
    let mut missing = result.clone();
    missing.programs[0]
        .source_files
        .retain(|member| member.path != witness.entry.path);
    assert!(matches!(
        decode_packet(&request, &missing, json!([&witness]), false),
        Err(TypeScriptProgramError::Identity)
    ));
    let mut misplaced = result.clone();
    misplaced.programs[0].configuration_lookup_end = Some(2);
    assert!(matches!(
        decode_packet(&request, &misplaced, json!([&witness]), false),
        Err(TypeScriptProgramError::Lookup)
    ));
    let mut mismatched_hash = result.clone();
    mismatched_hash.programs[0]
        .source_files
        .iter_mut()
        .find(|member| member.path == witness.runtime_installer.path)
        .unwrap()
        .content_hash = "other".to_owned();
    assert!(matches!(
        decode_packet(&request, &mismatched_hash, json!([&witness]), false),
        Err(TypeScriptProgramError::Identity)
    ));
    assert!(matches!(
        decode_packet(&request, &result, json!([&witness, &witness]), true),
        Err(TypeScriptProgramError::Identity)
    ));
    let mut repeated = witness.clone();
    repeated.compiler = repeated.entry.clone();
    assert!(matches!(
        decode_packet(&request, &result, json!([repeated]), false),
        Err(TypeScriptProgramError::Identity)
    ));
}

#[test]
fn vue_template_refuses_unsupported_geometry_unknown_fields_and_caps() {
    let (request, result, witness) = fixture("<div>λ</div>", '\'');
    for (field, change) in [
        ("construction", json!({"start":0,"end":1})),
        (
            "property",
            json!({"start":witness.callee.start,"end":witness.callee.end}),
        ),
        (
            "interior",
            json!({"start":witness.interior.start,"end":witness.interior.end+1}),
        ),
        (
            "literal",
            json!({"start":witness.literal.start+1,"end":witness.literal.end-1}),
        ),
        (
            "callee",
            json!({"start":witness.callee.start+1,"end":witness.callee.end}),
        ),
    ] {
        let mut wrong = serde_json::to_value(&witness).unwrap();
        wrong[field] = change;
        assert!(
            matches!(
                decode_packet(&request, &result, json!([wrong]), false),
                Err(TypeScriptProgramError::Source)
            ),
            "{field}"
        );
    }
    let mut endpoint = serde_json::to_value(&witness).unwrap();
    endpoint["entry"]["span"]["end"] = json!(100_000);
    assert!(matches!(
        decode_packet(&request, &result, json!([endpoint]), false),
        Err(TypeScriptProgramError::Source)
    ));
    for rows in [
        serde_json::Value::Null,
        json!([{"source":"main.ts","extra":true}]),
    ] {
        assert!(matches!(
            decode_packet(&request, &result, rows, true),
            Err(TypeScriptProgramError::Json(_))
        ));
    }
    let (mut wide_request, result, witness) = fixture("<div/>", '\'');
    wide_request.limits.max_output_bytes = TYPESCRIPT_PROGRAM_MAX_OUTPUT_BYTES;
    let rows = json!(vec![witness; 4097]);
    assert!(matches!(
        decode_packet(&wide_request, &result, rows, true),
        Err(TypeScriptProgramError::Limit)
    ));
    let (request, result, witness) = fixture(&"a".repeat(64 * 1024), '\'');
    assert!(matches!(
        decode_packet(&request, &result, json!([witness]), false),
        Err(TypeScriptProgramError::Limit)
    ));
    for body in [
        "<div>\\u03bb</div>",
        "<div>bad'quote</div>",
        "<div>bad\nline</div>",
        "<div>bad\u{2028}line</div>",
        "<div>bad\u{2029}line</div>",
        "",
    ] {
        let (request, result, witness) = fixture(body, '\'');
        assert!(matches!(
            decode_packet(&request, &result, json!([witness]), false),
            Err(TypeScriptProgramError::Source)
        ));
    }
    let mut packet = serde_json::to_value(&wide_request).unwrap();
    packet["vue_template_witnesses"] = json!([]);
    assert!(serde_json::from_value::<TypeScriptProgramRequest>(packet).is_err());
}

#[test]
fn vue_template_witnesses_follow_compiler_utf16_path_order() {
    let (mut request, mut result, witness) = fixture("<div/>", '\'');
    let input = request
        .sources
        .iter()
        .find(|source| source.path == SITE)
        .unwrap()
        .clone();
    let program = &mut result.programs[0];
    let mut add_source = |relative: &str, file_id: &str| {
        let path = format!("{ROOT}{relative}");
        request.sources.push(TypeScriptProgramSource {
            path: relative.to_owned(),
            file_id: file_id.to_owned(),
            ..input.clone()
        });
        program.source_files.push(TypeScriptProgramMember {
            path: path.clone(),
            origin: TypeScriptProgramOrigin::Project,
            file_id: Some(file_id.to_owned()),
            content_hash: input.content_hash.clone(),
            sha256: None,
        });
        result.lookups.push(TypeScriptProgramLookup {
            path: path.clone(),
            operation: TypeScriptProgramLookupOperation::ReadFile,
            outcome: TypeScriptProgramLookupOutcome::Present,
            content_hash: Some(input.content_hash.clone()),
            origin: None,
            context_digest: None,
            sha256: None,
        });
        TypeScriptProgramVueTemplateWitness {
            source: path,
            ..witness.clone()
        }
    };
    let astral = add_source("src/\u{1f600}.ts", "site-astral");
    let bmp = add_source("src/\u{e000}.ts", "site-bmp");
    assert!(bmp.source < astral.source);
    program.lookup_end = result.lookups.len();

    assert!(decode_packet(&request, &result, json!([&astral, &bmp]), false).is_ok());
    assert!(matches!(
        decode_packet(&request, &result, json!([&bmp, &astral]), false),
        Err(TypeScriptProgramError::Identity)
    ));
}

#[test]
fn vue_template_optional_empty_section_is_compatible() {
    let (request, result) = super::fixture();
    let decoded = decode_packet(&request, &result, json!([]), false).unwrap();
    assert_eq!(decoded.programs[0].vue_template_witnesses, Some(Vec::new()));
}
