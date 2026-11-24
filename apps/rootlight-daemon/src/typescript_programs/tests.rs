//! Verifies host-policy admission without starting an interpreter or compiler.
//! Fake external tools exercise metadata validation; native execution retains
//! responsibility for authenticating actual tool bytes at isolated staging.

use super::*;
use rootlight_adapter_host::typescript_program_driver_source;
use rootlight_service::CancellationReason;
use serde_json::{Value, json};
use tempfile::{TempDir, tempdir};

struct Fixture {
    _directory: TempDir,
    root: PathBuf,
    tools: PathBuf,
    policy: Value,
    manifest: Value,
    template: Value,
}

#[test]
fn packaged_compiler_requires_versioned_executable_and_excludes_external_compilers() {
    let mut fixture = Fixture::new();
    fixture.manifest["compiler_from_package"] = json!(true);
    fixture.rewrite_manifest();
    let raw = serde_json::to_vec(&fixture.policy).unwrap();
    assert!(matches!(
        load_bytes_at(&raw, &Cancellation::new(), Some(&fixture.tools)),
        Err(PolicyError::Tools)
    ));
    fixture.manifest["members"]
        .as_array_mut()
        .unwrap()
        .truncate(2);
    fixture.rewrite_manifest();
    let raw = serde_json::to_vec(&fixture.policy).unwrap();
    assert!(matches!(
        load_bytes_at(&raw, &Cancellation::new(), None),
        Err(PolicyError::Tools)
    ));
}

#[cfg(windows)]
#[test]
#[ignore = "requires a staged authentic compiler payload"]
fn package_compiler_is_admitted_only_with_a_pinned_host_template() {
    let mut fixture = Fixture::new();
    let version = fixture.tools.join("versions/1.2.3");
    let executable = version.join("bin/rootlight-daemon.exe");
    fs::create_dir_all(executable.parent().unwrap()).unwrap();
    fs::write(&executable, b"inert layout control").unwrap();
    let staged = PathBuf::from(std::env::var_os("ROOTLIGHT_TEST_TYPESCRIPT_PAYLOAD").unwrap());
    let installed = version.join(typescript_package::DESTINATION);
    let mut libraries = Vec::new();
    for member in typescript_package::verify(&staged).unwrap() {
        let destination = installed.join(&member.entry.path);
        fs::create_dir_all(destination.parent().unwrap()).unwrap();
        fs::write(destination, &member.bytes).unwrap();
        if member.entry.role == typescript_package::Role::Declaration {
            libraries.push(json!({
                "path": member.entry.path.strip_prefix("compiler/").unwrap(),
                "text": std::str::from_utf8(&member.bytes).unwrap(),
                "content_hash": rootlight_ids::content_hash(&member.bytes).to_string(),
            }));
        }
    }
    fixture.manifest["compiler_from_package"] = json!(true);
    fixture.manifest["members"]
        .as_array_mut()
        .unwrap()
        .truncate(2);
    fixture.rewrite_manifest();
    let cancel = Cancellation::new();
    let mut members = serde_json::from_value::<ToolManifest>(fixture.manifest.clone())
        .unwrap()
        .members;
    add_package_compiler(&mut members, Some(&executable), &cancel).unwrap();
    assert_eq!(members.len(), 76);
    let bundle = tool_bundle(members, &[fixture.root.canonicalize().unwrap()], &cancel).unwrap();
    fixture.template["compiler"]["bundle_digest"] = json!(
        blake3::Hash::from(bundle.fingerprint())
            .to_hex()
            .to_string()
    );
    fixture.template["libraries"] = json!(libraries);
    fixture.rewrite_template();
    let raw = serde_json::to_vec(&fixture.policy).unwrap();
    let admitted = load_bytes_at(&raw, &cancel, Some(&executable)).unwrap();
    assert_eq!(admitted.len(), 1);
    assert_eq!(admitted[0].root, fixture.root.canonicalize().unwrap());
    assert_eq!(admitted[0].provider.request_template().libraries.len(), 73);
    fixture.template["compiler"]["bundle_digest"] = json!("0".repeat(64));
    fixture.rewrite_template();
    let raw = serde_json::to_vec(&fixture.policy).unwrap();
    assert!(matches!(
        load_bytes_at(&raw, &cancel, Some(&executable)),
        Err(PolicyError::Template)
    ));
}

fn pinned(path: &Path, raw: &[u8]) -> Value {
    fs::write(path, raw).unwrap();
    json!({"path": path, "bytes": raw.len(), "blake3": blake3::hash(raw).to_hex().to_string()})
}

impl Fixture {
    fn new() -> Self {
        let directory = tempdir().unwrap();
        let root = directory.path().join("project");
        let tools = directory.path().join("host-tools");
        fs::create_dir(&root).unwrap();
        fs::create_dir(&tools).unwrap();
        let driver = typescript_program_driver_source();
        let declaration = b"declare const observed: string;";
        let declarations = [
            ("node_executable", "node.exe", "node", b"n".as_slice()),
            ("driver", "driver.cjs", "driver", driver),
            (
                "compiler",
                "compiler/lib/typescript.js",
                "compiler",
                b"c".as_slice(),
            ),
            (
                "declaration",
                "compiler/lib/lib.d.ts",
                "declaration",
                declaration.as_slice(),
            ),
        ];
        let members: Vec<_> = declarations
            .into_iter()
            .map(|(role, name, file, bytes)| {
                let source = tools.join(file);
                fs::write(&source, bytes).unwrap();
                json!({"role":role, "name":name, "source":source,
                "bytes":bytes.len(), "blake3":blake3::hash(bytes).to_hex().to_string()})
            })
            .collect();
        let manifest = json!({"schema":"rootlight.typescript_program_toolchain/1", "members":members,
            "memory_bytes":1073741824, "cpu_ms":120000, "wall_ms":180000});
        let decoded: ToolManifest = serde_json::from_value(manifest.clone()).unwrap();
        let bundle = tool_bundle(
            decoded.members,
            &[root.canonicalize().unwrap()],
            &Cancellation::new(),
        )
        .unwrap();
        let template = json!({
            "schema":"rootlight.typescript_program_request/1", "request_id":"host-policy-template",
            "compiler":{"version":"4.9.5", "bundle_digest":blake3::Hash::from(bundle.fingerprint()).to_hex().to_string()},
            "profiles":[{"id":"selected", "config_path":"tsconfig.json", "options_overrides":{}}],
            "sources":[], "libraries":[{"path":"lib/lib.d.ts", "text":String::from_utf8(declaration.to_vec()).unwrap(),
                "content_hash":rootlight_ids::content_hash(declaration).to_string()}],
            "limits":{"max_lookups":64, "max_output_bytes":4096, "max_program_files":32, "max_programs":1}
        });
        let manifest_pin = pinned(
            &tools.join("manifest.json"),
            &serde_json::to_vec(&manifest).unwrap(),
        );
        let template_pin = pinned(
            &tools.join("template.json"),
            &serde_json::to_vec(&template).unwrap(),
        );
        let policy = json!({"schema":POLICY_SCHEMA, "bindings":[{
            "root":root, "tool_manifest":manifest_pin, "request_template":template_pin
        }]});
        Self {
            _directory: directory,
            root,
            tools,
            policy,
            manifest,
            template,
        }
    }

    fn rewrite_manifest(&mut self) {
        self.policy["bindings"][0]["tool_manifest"] = pinned(
            &self.tools.join("manifest.json"),
            &serde_json::to_vec(&self.manifest).unwrap(),
        );
    }

    fn rewrite_template(&mut self) {
        self.policy["bindings"][0]["request_template"] = pinned(
            &self.tools.join("template.json"),
            &serde_json::to_vec(&self.template).unwrap(),
        );
    }

    fn bind_template_to_manifest(&mut self) {
        let manifest: ToolManifest = serde_json::from_value(self.manifest.clone()).unwrap();
        let bundle = tool_bundle(
            manifest.members,
            &[self.root.canonicalize().unwrap()],
            &Cancellation::new(),
        )
        .unwrap();
        self.template["compiler"]["bundle_digest"] = json!(
            blake3::Hash::from(bundle.fingerprint())
                .to_hex()
                .to_string()
        );
        self.rewrite_template();
    }

    fn load(&self) -> Result<Vec<Binding>, PolicyError> {
        load_bytes(
            &serde_json::to_vec(&self.policy).unwrap(),
            &Cancellation::new(),
        )
    }
}

fn rejected(result: Result<Vec<Binding>, PolicyError>, expected: PolicyError) {
    assert!(matches!(result, Err(error) if error == expected));
}

#[test]
fn pinned_external_tools_and_source_empty_template_construct_without_execution() {
    let fixture = Fixture::new();
    let bindings = fixture.load().unwrap();
    assert_eq!(bindings.len(), 1);
    assert_eq!(bindings[0].root, fixture.root.canonicalize().unwrap());
    assert!(bindings[0].provider.request_template().sources.is_empty());
    assert_eq!(bindings[0].provider.request_template().libraries.len(), 1);
    assert_eq!(
        bindings[0].provider.identity(),
        fixture.load().unwrap()[0].provider.identity()
    );
}

#[test]
fn unknown_fields_and_schemas_do_not_create_authority() {
    for placement in ["policy", "binding", "pin"] {
        let mut fixture = Fixture::new();
        let target = match placement {
            "policy" => &mut fixture.policy,
            "binding" => &mut fixture.policy["bindings"][0],
            _ => &mut fixture.policy["bindings"][0]["tool_manifest"],
        };
        target["execute"] = json!("private-source-marker");
        rejected(fixture.load(), PolicyError::Schema);
    }
    let mut fixture = Fixture::new();
    fixture.policy["schema"] = json!("rootlight.typescript_program_policy/2");
    rejected(fixture.load(), PolicyError::Schema);
    fixture.policy["schema"] = json!(POLICY_SCHEMA);
    fixture.manifest["execute"] = json!("private-source-marker");
    fixture.rewrite_manifest();
    rejected(fixture.load(), PolicyError::Schema);
}

#[test]
fn roots_are_canonicalized_and_deduplicated_before_inputs_are_opened() {
    let mut fixture = Fixture::new();
    let mut duplicate = fixture.policy["bindings"][0].clone();
    duplicate["root"] = json!(fixture.root.join("."));
    duplicate["tool_manifest"]["bytes"] = json!(u64::MAX);
    fixture.policy["bindings"]
        .as_array_mut()
        .unwrap()
        .push(duplicate);
    rejected(fixture.load(), PolicyError::Path);
}

#[test]
fn binding_count_and_aggregate_input_memory_are_bounded_before_reads() {
    let mut fixture = Fixture::new();
    let selection = fixture.policy["bindings"][0].clone();
    fixture.policy["bindings"] = json!(vec![selection; MAX_BINDINGS + 1]);
    rejected(fixture.load(), PolicyError::Limit);
    let mut fixture = Fixture::new();
    fixture.policy["bindings"][0]["request_template"]["bytes"] = json!(MAX_INPUT_BYTES);
    rejected(fixture.load(), PolicyError::Limit);
    rejected(
        load_bytes(
            &vec![b' '; usize::try_from(POLICY_BYTES).unwrap() + 1],
            &Cancellation::new(),
        ),
        PolicyError::Limit,
    );
}

#[test]
fn manifest_and_template_pins_require_exact_lengths_and_lowercase_hashes() {
    for field in ["tool_manifest", "request_template"] {
        for broken in ["length", "digest", "uppercase"] {
            let mut fixture = Fixture::new();
            let pin = &mut fixture.policy["bindings"][0][field];
            match broken {
                "length" => pin["bytes"] = json!(pin["bytes"].as_u64().unwrap() + 1),
                "digest" => pin["blake3"] = json!("0".repeat(64)),
                _ => pin["blake3"] = json!("A".repeat(64)),
            }
            rejected(fixture.load(), PolicyError::Integrity);
        }
    }
}

#[test]
fn input_paths_and_all_tool_roles_must_stay_outside_every_authorized_root() {
    for field in ["tool_manifest", "request_template"] {
        let mut fixture = Fixture::new();
        let original = PathBuf::from(
            fixture.policy["bindings"][0][field]["path"]
                .as_str()
                .unwrap(),
        );
        let pin = pinned(
            &fixture.root.join("project-input.json"),
            &fs::read(original).unwrap(),
        );
        fixture.policy["bindings"][0][field] = pin;
        rejected(fixture.load(), PolicyError::Path);
    }
    let mut fixture = Fixture::new();
    let node = fixture.root.join("node");
    fs::write(&node, b"n").unwrap();
    fixture.manifest["members"][0]["source"] = json!(node);
    fixture.rewrite_manifest();
    rejected(fixture.load(), PolicyError::Path);

    let mut fixture = Fixture::new();
    let other_root = fixture._directory.path().join("other-project");
    fs::create_dir(&other_root).unwrap();
    let other_template = pinned(
        &other_root.join("template.json"),
        &serde_json::to_vec(&fixture.template).unwrap(),
    );
    let mut other = fixture.policy["bindings"][0].clone();
    other["root"] = json!(other_root);
    fixture.policy["bindings"]
        .as_array_mut()
        .unwrap()
        .push(other);
    fixture.policy["bindings"][0]["request_template"] = other_template;
    rejected(fixture.load(), PolicyError::Path);
}

#[test]
fn relative_parent_and_non_directory_roots_are_rejected() {
    for kind in ["relative", "parent", "file"] {
        let mut fixture = Fixture::new();
        let path = match kind {
            "relative" => PathBuf::from("relative"),
            "parent" => fixture.root.join(".."),
            _ => fixture.tools.join("node"),
        };
        fixture.policy["bindings"][0]["root"] = json!(path);
        rejected(fixture.load(), PolicyError::Path);
    }
    let mut fixture = Fixture::new();
    fixture.policy["bindings"][0]["tool_manifest"]["path"] = json!("manifest.json");
    rejected(fixture.load(), PolicyError::Path);
}

#[test]
fn reviewed_resource_profile_fits_and_zero_or_excessive_limits_fail() {
    let fixture = Fixture::new();
    let manifest: ToolManifest = serde_json::from_value(fixture.manifest).unwrap();
    validate_resources(&manifest).unwrap();
    for field in ["memory_bytes", "cpu_ms", "wall_ms"] {
        let maximum = match field {
            "memory_bytes" => u64::try_from(MAX_MEMORY_BYTES).unwrap(),
            "cpu_ms" => MAX_CPU_MS,
            _ => MAX_WALL_MS,
        };
        for value in [0, maximum + 1] {
            let mut fixture = Fixture::new();
            fixture.manifest[field] = json!(value);
            fixture.rewrite_manifest();
            rejected(fixture.load(), PolicyError::Limit);
        }
    }
}

#[test]
fn source_bearing_templates_and_replacement_driver_metadata_are_rejected() {
    let mut fixture = Fixture::new();
    fixture.template["sources"] =
        json!([{"path":"tsconfig.json", "text":"{}", "file_id":"config", "content_hash":"config"}]);
    fixture.rewrite_template();
    rejected(fixture.load(), PolicyError::Template);
    let mut fixture = Fixture::new();
    fixture.manifest["members"][1]["blake3"] = json!("0".repeat(64));
    fixture.rewrite_manifest();
    fixture.bind_template_to_manifest();
    rejected(fixture.load(), PolicyError::Template);
    let mut fixture = Fixture::new();
    fixture.template["libraries"][0]["text"] = json!("declare const substituted: string;");
    fixture.template["libraries"][0]["content_hash"] =
        json!(rootlight_ids::content_hash(b"declare const substituted: string;").to_string());
    fixture.rewrite_template();
    rejected(fixture.load(), PolicyError::Template);
}

#[test]
fn any_invalid_selection_rejects_the_complete_policy() {
    let mut fixture = Fixture::new();
    let other_root = fixture._directory.path().join("other-project");
    fs::create_dir(&other_root).unwrap();
    let mut second = fixture.policy["bindings"][0].clone();
    second["root"] = json!(other_root);
    second["request_template"]["blake3"] = json!("0".repeat(64));
    fixture.policy["bindings"]
        .as_array_mut()
        .unwrap()
        .push(second);
    rejected(fixture.load(), PolicyError::Integrity);
}

#[test]
fn cancellation_precedes_policy_decode_and_never_becomes_unavailable() {
    let cancellation = Cancellation::new();
    cancellation.cancel(CancellationReason::Shutdown);
    rejected(
        load_bytes(b"not-json-private-source-marker", &cancellation),
        PolicyError::Cancelled,
    );
    let fixture = Fixture::new();
    let selected = fixture.load().unwrap().pop().unwrap();
    assert!(matches!(
        selected
            .provider
            .capture(selected.provider.request_template(), &cancellation),
        Err(FirstSliceTypeScriptProgramError::Cancelled(_))
    ));
}

#[test]
fn public_policy_errors_contain_no_untrusted_input() {
    let error = match load_bytes(b"private-source-marker", &Cancellation::new()) {
        Err(error) => error,
        Ok(_) => panic!("malformed policy was accepted"),
    };
    assert!(!format!("{error:?}: {error}").contains("private-source-marker"));
}

#[test]
fn absent_private_policy_selects_nothing_and_cancelled_load_stays_cancelled() {
    let directory = tempdir().unwrap();
    let paths = RuntimePaths::new(
        directory.path().join("state"),
        directory.path().join("runtime"),
    )
    .unwrap();
    paths.prepare_owner().unwrap();
    assert!(load(&paths, &Cancellation::new()).unwrap().is_empty());
    let cancellation = Cancellation::new();
    cancellation.cancel(CancellationReason::Shutdown);
    rejected(load(&paths, &cancellation), PolicyError::Cancelled);
}

fn vue_compiler_pins() -> Value {
    let pin = |path: &str| json!({"path": path, "content_hash": rootlight_ids::content_hash(path.as_bytes())});
    json!({
        "entry": pin("src/entry.ts"),
        "runtime_installer": pin("src/install.ts"),
        "compiler": pin("src/compiler.ts")
    })
}

#[test]
fn private_vue_compiler_pins_change_identity_without_changing_the_stock_template() {
    let mut fixture = Fixture::new();
    let stock = fixture.load().unwrap().remove(0);
    fixture.policy["bindings"][0]["vue_compiler_authority"] = vue_compiler_pins();
    let configured = fixture.load().unwrap().remove(0);
    assert_eq!(configured.root, stock.root);
    let cancellation = Cancellation::new();
    assert_eq!(
        configured
            .provider
            .request_template()
            .encode_template(&cancellation)
            .unwrap(),
        stock
            .provider
            .request_template()
            .encode_template(&cancellation)
            .unwrap(),
    );
    assert_ne!(configured.provider.identity(), stock.provider.identity());
    assert_eq!(
        configured.provider.identity(),
        fixture.load().unwrap()[0].provider.identity()
    );
    fixture.policy["bindings"][0]["vue_compiler_authority"]["entry"]["content_hash"] =
        json!(rootlight_ids::content_hash(b"edited reviewed pin"));
    assert_ne!(
        configured.provider.identity(),
        fixture.load().unwrap()[0].provider.identity()
    );
}

#[test]
fn vue_compiler_policy_refuses_invalid_authority_and_request_self_admission() {
    for bad in [
        Value::Null,
        json!({"entry": vue_compiler_pins()["entry"]}),
        json!({"entry": 0, "runtime_installer": 0, "compiler": 0, "extra": true}),
    ] {
        let mut fixture = Fixture::new();
        fixture.policy["bindings"][0]["vue_compiler_authority"] = bad;
        rejected(fixture.load(), PolicyError::Schema);
    }
    for path in [
        "src//entry.ts",
        "src/../entry.ts",
        "src/./entry.ts",
        "/entry.ts",
        "C:/entry.ts",
        "src\\entry.ts",
        "src/install.ts",
        "SRC/INSTALL.TS",
        "src/entry.ts\n",
        "src/installer.ts.",
    ] {
        let mut fixture = Fixture::new();
        let mut authority = vue_compiler_pins();
        authority["entry"]["path"] = json!(path);
        fixture.policy["bindings"][0]["vue_compiler_authority"] = authority;
        rejected(fixture.load(), PolicyError::Template);
    }
    let mut fixture = Fixture::new();
    let mut authority = vue_compiler_pins();
    authority["entry"]["content_hash"] = json!("fake");
    fixture.policy["bindings"][0]["vue_compiler_authority"] = authority;
    rejected(fixture.load(), PolicyError::Schema);

    let mut fixture = Fixture::new();
    fixture.template["vue_compiler_authority"] = vue_compiler_pins();
    fixture.rewrite_template();
    rejected(fixture.load(), PolicyError::Template);
    fixture
        .template
        .as_object_mut()
        .unwrap()
        .remove("vue_compiler_authority");
    fixture.rewrite_template();
    fixture.manifest["vue_compiler_authority"] = vue_compiler_pins();
    fixture.rewrite_manifest();
    rejected(fixture.load(), PolicyError::Schema);
}
