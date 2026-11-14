//! Optional native acceptance uses explicitly pinned local compiler prerequisites.
//! Repository source is packet data; a throwing initializer must never execute.

#![cfg(windows)]

use std::{
    path::{Path, PathBuf},
    time::Duration,
};

use rootlight_adapter_host::{
    TypeScriptProgramExecutionError, execute_isolated_typescript_program,
    execute_isolated_typescript_program_observed,
    typescript_program::{TypeScriptProgramFailureCode, TypeScriptProgramRequest},
};
use rootlight_cancel::Cancellation;
use rootlight_sandbox::{
    AdapterExecutableDigest, AdapterSandboxLimits, AdapterToolBundle, AdapterToolMember,
    AdapterToolMemberRole,
};

fn pin(name: &str, path: &Path) -> AdapterExecutableDigest {
    let actual = blake3::hash(&std::fs::read(path).unwrap());
    assert_eq!(
        actual.to_hex().as_str(),
        std::env::var(name).expect("explicit reviewed prerequisite identity is required")
    );
    AdapterExecutableDigest::from_bytes(*actual.as_bytes())
}

fn bundle() -> AdapterToolBundle {
    let node = PathBuf::from(
        std::env::var_os("ROOTLIGHT_TEST_NODE").expect("explicit Node prerequisite is required"),
    );
    let compiler = PathBuf::from(
        std::env::var_os("ROOTLIGHT_TEST_TYPESCRIPT_COMPILER_DIR")
            .expect("explicit TypeScript prerequisite is required"),
    )
    .join("lib/typescript.js");
    let driver = Path::new(env!("CARGO_MANIFEST_DIR")).join("typescript-program-driver.cjs");
    let members = [
        (
            AdapterToolMemberRole::NodeExecutable,
            "node.exe",
            node.clone(),
            pin("ROOTLIGHT_TEST_NODE_BLAKE3", &node),
        ),
        (
            AdapterToolMemberRole::Driver,
            "driver.cjs",
            driver.clone(),
            AdapterExecutableDigest::from_bytes(
                *blake3::hash(&std::fs::read(&driver).unwrap()).as_bytes(),
            ),
        ),
        (
            AdapterToolMemberRole::Compiler,
            "compiler/lib/typescript.js",
            compiler.clone(),
            pin("ROOTLIGHT_TEST_TYPESCRIPT_COMPILER_BLAKE3", &compiler),
        ),
    ]
    .into_iter()
    .map(|(role, name, path, digest)| {
        AdapterToolMember::new(
            role,
            name.to_owned(),
            path.clone(),
            std::fs::metadata(path).unwrap().len(),
            digest,
        )
        .unwrap()
    })
    .collect();
    AdapterToolBundle::new(members, &Cancellation::new()).unwrap()
}

#[test]
#[ignore = "requires explicitly pinned Node and TypeScript 4.9.5 prerequisites"]
fn typescript_program_native_capture_keeps_transitive_sources_inert() {
    let tools = bundle();
    let texts = [
        (
            "tsconfig.json",
            "{\"compilerOptions\":{\"noLib\":true,\"moduleResolution\":\"node\",\"module\":\"esnext\",\"noEmit\":true},\"files\":[\"src/main.ts\"]}",
        ),
        (
            "src/main.ts",
            "// λ🙂\nimport { value } from '../support/dep';\nexport const result = value;\nconst inert = (() => { throw new Error('project execution forbidden') })();\n",
        ),
        ("support/dep.ts", "export const value = 42;\n"),
    ];
    let sources = texts
        .iter()
        .enumerate()
        .map(|(index, (path, text))| {
            serde_json::json!({
                "path":path,"text":text,"file_id":format!("fixture-{index}"),
                "content_hash":rootlight_ids::content_hash(text.as_bytes()).to_string(),
            })
        })
        .collect::<Vec<_>>();
    let request: TypeScriptProgramRequest = serde_json::from_value(serde_json::json!({
        "schema":"rootlight.typescript_program_request/1","request_id":"native-transitive-inert",
        "compiler":{"version":"4.9.5","bundle_digest":blake3::Hash::from(tools.fingerprint()).to_hex().as_str()},
        "profiles":[{"id":"check","config_path":"tsconfig.json","options_overrides":{}}],
        "sources":sources,"libraries":[],
        "limits":{"max_lookups":4096,"max_output_bytes":1024*1024,"max_program_files":128,"max_programs":1},
    })).unwrap();
    let capture = execute_isolated_typescript_program(
        tools,
        &request,
        AdapterSandboxLimits::new(1024 * 1024 * 1024, Duration::from_secs(30)).unwrap(),
        Duration::from_secs(60),
        &Cancellation::new(),
    )
    .unwrap();
    assert!(capture.isolation().permits_deep_adapter());
    let value = serde_json::to_value(capture.capture()).unwrap();
    assert_eq!(value["scope"], "compiler_program_only");
    let program = &value["programs"][0];
    assert_eq!(
        program["root_files"],
        serde_json::json!(["/__rootlight_project__/src/main.ts"])
    );
    assert!(
        program["source_files"]
            .as_array()
            .unwrap()
            .iter()
            .any(|file| file["path"] == "/__rootlight_project__/support/dep.ts")
    );
    assert_eq!(program["imports"].as_array().unwrap().len(), 1);
    let import = &program["imports"][0];
    assert_eq!(import["target"], "/__rootlight_project__/support/dep.ts");
    assert!(
        import["symbol_declaration_files"]
            .as_array()
            .unwrap()
            .iter()
            .any(|file| file == "/__rootlight_project__/support/dep.ts")
    );
    let main = texts[1].1;
    let start = usize::try_from(import["literal_start"].as_u64().unwrap()).unwrap();
    let end = usize::try_from(import["literal_end"].as_u64().unwrap()).unwrap();
    assert_eq!(&main[start..end], "'../support/dep'");

    let mut unsupported = request.clone();
    unsupported.profiles[0]
        .options_overrides
        .insert("moduleResolution".to_owned(), serde_json::json!("node16"));
    let mut observed = Vec::new();
    let error = execute_isolated_typescript_program_observed(
        bundle(),
        &unsupported,
        AdapterSandboxLimits::new(1024 * 1024 * 1024, Duration::from_secs(30)).unwrap(),
        Duration::from_secs(60),
        &Cancellation::new(),
        |bytes| {
            observed.extend_from_slice(bytes);
            Ok(())
        },
    )
    .unwrap_err();
    assert!(matches!(
        error,
        TypeScriptProgramExecutionError::Worker(TypeScriptProgramFailureCode::UnsupportedOptions)
    ));
    let failure: serde_json::Value = serde_json::from_slice(&observed).unwrap();
    assert_eq!(failure["schema"], "rootlight.typescript_program_failure/1");
    assert_eq!(failure["code"], "unsupported_options");
}
