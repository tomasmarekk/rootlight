//! Prettier's extensionless configuration keeps a YAML source route, including
//! JSON flow documents. Naming proves syntax selection, not configuration validity.

use super::*;

const ORIGINAL: &[u8] = include_bytes!("../../tests/fixtures/prettier/vue.prettierrc");

#[test]
fn prettier_filename_is_exact_and_preserves_terminal_extension_routes() {
    for path in [".prettierrc", "config/.prettierrc", "config\\.PRETTIERRC"] {
        assert_eq!(filename_language(path), Some("yaml"));
    }
    for path in [".prettierrc", "config/.prettierrc"] {
        let path = RelativePath::parse(Path::new(path)).unwrap();
        for content in [
            ORIGINAL,
            b"{\"semi\": false, \"singleQuote\": true}".as_slice(),
            b"semi: [unfinished".as_slice(),
        ] {
            let (_, signals) = classify(&path, content);
            assert!(signals.contains(&LanguageSignal {
                language: "yaml".to_owned(),
                evidence: LanguageEvidence::Filename,
            }));
        }
        let (_, prefix) = classify_prefix(&path, &ORIGINAL[..1], true, false);
        assert!(prefix.iter().any(|signal| {
            signal.language == "yaml" && signal.evidence == LanguageEvidence::Filename
        }));
    }
    for (path, extension) in [
        (".prettierrc.bak", None),
        ("other.prettierrc", None),
        (".prettierrc.json", Some("json")),
        (".prettierrc.yml", Some("yaml")),
        (".prettierrc.js", Some("javascript")),
        (".prettierrc/example.json", Some("json")),
    ] {
        assert_eq!(filename_language(path), None, "{path}");
        assert_eq!(extension_language(path), extension, "{path}");
    }
    let capability = language_capabilities()
        .iter()
        .find(|row| row.language == "yaml")
        .unwrap();
    assert_eq!(capability.detectors, ["extension", "filename"]);
    assert_eq!(capability.analyzers, ["treesitter"]);
}

#[test]
fn prettier_discovery_preserves_encoding_configuration_and_opaque_sources() {
    let temporary = local_tempdir();
    write_fixture(&temporary, ".prettierrc", ORIGINAL);
    write_fixture(&temporary, "json/.prettierrc", b"{\"semi\":false}\n");
    let text = "semi: false\n# marker λ😀\n";
    let mut le = vec![0xff, 0xfe];
    le.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
    let mut be = vec![0xfe, 0xff];
    be.extend(text.encode_utf16().flat_map(u16::to_be_bytes));
    write_fixture(&temporary, "le/.prettierrc", &le);
    write_fixture(&temporary, "be/.prettierrc", &be);
    write_fixture(
        &temporary,
        "forced/.prettierrc",
        b"pub fn configured() {}\n",
    );
    write_fixture(&temporary, "opaque/.prettierrc", &[0xff, 0xfe, 0, 0xd8]);
    write_fixture(&temporary, "binary/.prettierrc", b"\0binary");
    let config = ConfigSnapshot::resolve(&[ConfigLayer {
        source: ConfigSource::User,
        contents: "version='1.3'\n[extensions.source-languages]\nversion='1.0'\ncritical=true\n[extensions.source-languages.data.paths]\n'forced/.prettierrc'='rust'\n",
    }]).unwrap();
    let root = fixture_root(&temporary, b"prettier-source-preservation");
    let policy = DiscoveryPolicy::build(Vec::new(), true).unwrap();
    let result = discover_with_snapshots(
        &root,
        &config,
        &policy,
        DiscoveryLimits::from_config(&config),
        BTreeMap::new(),
        &Cancellation::new(),
    )
    .unwrap();
    assert_eq!(result.manifest.inputs.len(), 6);
    assert_eq!(result.manifest.exclusions.len(), 1);
    assert_eq!(result.manifest.exclusions[0].path, "binary/.prettierrc");
    assert_eq!(
        result.manifest.exclusions[0].reason,
        ExclusionReason::Binary
    );
    for (path, bytes, encoding) in [
        (".prettierrc", ORIGINAL, "utf-8"),
        ("le/.prettierrc", le.as_slice(), "utf-16le"),
        ("be/.prettierrc", be.as_slice(), "utf-16be"),
        ("opaque/.prettierrc", &[0xff, 0xfe, 0, 0xd8], "bytes"),
    ] {
        let input = result
            .manifest
            .inputs
            .iter()
            .find(|row| row.path == path)
            .unwrap();
        assert_eq!(input.encoding, encoding);
        assert_eq!(input.content_hash, content_hash(bytes));
        assert_eq!(result.snapshots[&input.file].content(), bytes);
        if encoding != "bytes" {
            assert!(input.language_signals.iter().any(|signal| {
                signal.language == "yaml" && signal.evidence == LanguageEvidence::Filename
            }));
        }
    }
    let forced = result
        .manifest
        .inputs
        .iter()
        .find(|row| row.path == "forced/.prettierrc")
        .unwrap();
    assert!(forced.language_signals.iter().any(|signal| {
        signal.language == "rust" && signal.evidence == LanguageEvidence::Configuration
    }));
}

#[test]
fn prettier_filename_does_not_bypass_source_byte_or_cancellation_limits() {
    let temporary = local_tempdir();
    write_fixture(&temporary, ".prettierrc", ORIGINAL);
    let root = fixture_root(&temporary, b"prettier-byte-admission");
    let policy = DiscoveryPolicy::build(Vec::new(), true).unwrap();
    let exact = DiscoveryLimits::new(100, 16, u64::try_from(ORIGINAL.len()).unwrap(), 100).unwrap();
    let admitted =
        discover_manifest_streaming(&root, &config(), &policy, exact, &Cancellation::new())
            .unwrap();
    assert_eq!(admitted.inputs.len(), 1);
    assert_eq!(admitted.inputs[0].content_hash, content_hash(ORIGINAL));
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
