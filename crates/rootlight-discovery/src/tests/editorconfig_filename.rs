//! EditorConfig's conventional filename selects existing literal INI syntax.
//! The route preserves source bytes and limits without evaluating editor settings.

use super::*;

const ORIGINAL: &[u8] = include_bytes!("../../tests/fixtures/editorconfig/vue.editorconfig");

#[test]
fn editorconfig_filename_is_exact_and_uses_the_existing_ini_profile() {
    for name in [
        ".editorconfig",
        "config/.editorconfig",
        "config\\.EDITORCONFIG",
    ] {
        assert_eq!(filename_language(name), Some("ini"));
        assert_eq!(extension_language(name), None);
    }
    for name in [
        ".editorconfig",
        "config/.editorconfig",
        "config/.EDITORCONFIG",
    ] {
        let path = RelativePath::parse(Path::new(name)).unwrap();
        let (_, signals) = classify(&path, ORIGINAL);
        assert!(signals.contains(&LanguageSignal {
            language: "ini".to_owned(),
            evidence: LanguageEvidence::Filename,
        }));
    }
    for (name, extension) in [
        ("editorconfig", None),
        ("other.editorconfig", None),
        (".editorconfig.bak", None),
        (".editorconfig.ini", Some("ini")),
        (".editorconfig.json", Some("json")),
        (".editorconfig/actual.rs", Some("rust")),
    ] {
        assert_eq!(filename_language(name), None, "{name}");
        assert_eq!(extension_language(name), extension, "{name}");
    }
    let capability = language_capabilities()
        .iter()
        .find(|profile| profile.language == "ini")
        .unwrap();
    assert_eq!(capability.detectors, ["extension", "filename"]);
    assert_eq!(capability.analyzers, ["native"]);
    assert_eq!(canonical_language("editorconfig"), None);
}

#[test]
fn editorconfig_discovery_preserves_original_bytes_config_and_binary_refusal() {
    let temporary = local_tempdir();
    write_fixture(&temporary, ".editorconfig", ORIGINAL);
    write_fixture(&temporary, "forced/.editorconfig", b"{\"root\":true}\n");
    write_fixture(&temporary, "binary/.editorconfig", b"\0binary");
    let config = ConfigSnapshot::resolve(&[ConfigLayer {
        source: ConfigSource::User,
        contents: "version='1.3'\n[extensions.source-languages]\nversion='1.0'\ncritical=true\n[extensions.source-languages.data.paths]\n'forced/.editorconfig'='json'\n",
    }])
    .unwrap();
    let root = fixture_root(&temporary, b"editorconfig-physical-source");
    let policy = DiscoveryPolicy::build(Vec::new(), true).unwrap();
    let found = discover_with_snapshots(
        &root,
        &config,
        &policy,
        DiscoveryLimits::from_config(&config),
        BTreeMap::new(),
        &Cancellation::new(),
    )
    .unwrap();
    assert_eq!(found.manifest.inputs.len(), 2);
    let original = found
        .manifest
        .inputs
        .iter()
        .find(|row| row.path == ".editorconfig")
        .unwrap();
    assert_eq!(original.content_hash, content_hash(ORIGINAL));
    assert_eq!(found.snapshots[&original.file].content(), ORIGINAL);
    let forced = found
        .manifest
        .inputs
        .iter()
        .find(|row| row.path == "forced/.editorconfig")
        .unwrap();
    assert!(forced.language_signals.iter().any(|signal| {
        signal.language == "json" && signal.evidence == LanguageEvidence::Configuration
    }));
    assert_eq!(found.manifest.exclusions.len(), 1);
    assert_eq!(found.manifest.exclusions[0].path, "binary/.editorconfig");
    assert_eq!(found.manifest.exclusions[0].reason, ExclusionReason::Binary);
}

#[test]
fn editorconfig_filename_preserves_source_byte_and_cancellation_admission() {
    let temporary = local_tempdir();
    write_fixture(&temporary, ".editorconfig", ORIGINAL);
    let root = fixture_root(&temporary, b"editorconfig-byte-admission");
    let policy = DiscoveryPolicy::build(Vec::new(), true).unwrap();
    let exact = DiscoveryLimits::new(100, 16, u64::try_from(ORIGINAL.len()).unwrap(), 100).unwrap();
    let found = discover_manifest_streaming(&root, &config(), &policy, exact, &Cancellation::new())
        .unwrap();
    assert_eq!(found.inputs.len(), 1);
    assert_eq!(found.inputs[0].content_hash, content_hash(ORIGINAL));
    let short =
        DiscoveryLimits::new(100, 16, u64::try_from(ORIGINAL.len() - 1).unwrap(), 100).unwrap();
    let refused =
        discover_manifest_streaming(&root, &config(), &policy, short, &Cancellation::new())
            .unwrap();
    assert!(refused.inputs.is_empty());
    assert_eq!(refused.exclusions.len(), 1);
    assert_eq!(refused.exclusions[0].reason, ExclusionReason::Oversized);
    let cancelled = Cancellation::new();
    cancelled.cancel(CancellationReason::ClientRequest);
    assert!(matches!(
        discover_manifest_streaming(&root, &config(), &policy, exact, &cancelled),
        Err(DiscoveryError::Cancelled(_))
    ));
}
