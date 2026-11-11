//! Snapshot headers select JavaScript syntax without certifying snapshot validity.

use super::*;

const HEADER: &[u8] = b"// Vitest Snapshot v1, https://vitest.dev/guide/snapshot.html";
const ORIGINAL: &[u8] =
    include_bytes!("../../tests/fixtures/javascript_snapshots/compileScript.spec.ts.snap");

fn has_js(signals: &[LanguageSignal]) -> bool {
    signals.iter().any(|signal| {
        signal.language == "javascript" && signal.evidence == LanguageEvidence::Content
    })
}

#[test]
fn snapshot_header_requires_the_terminal_path_and_exact_leading_version() {
    for name in [
        "case.snap",
        "__snapshots__/case.ts.snap",
        "nested/CASE.SNAP",
    ] {
        let path = RelativePath::parse(Path::new(name)).unwrap();
        assert_eq!(extension_language(name), None);
        assert!(has_js(&classify(&path, ORIGINAL).1));
        let malformed = [HEADER, b"\nexports[`unfinished"].concat();
        assert!(has_js(&classify(&path, &malformed).1));
    }
    for bytes in [
        b"exports[`name`] = `body`;".as_slice(),
        b"export function not_a_snapshot() {}\n".as_slice(),
        b"// Vitest Snapshot v2, https://vitest.dev/guide/snapshot.html\n",
        b"// Jest Snapshot v1, https://jestjs.io/docs/snapshot-testing\n",
        b"// prefix\n// Vitest Snapshot v1, https://vitest.dev/guide/snapshot.html\n",
        b"// Vitest Snapshot v1, https://vitest.dev/guide/snapshot.html.invalid\n",
    ] {
        let path = RelativePath::parse(Path::new("case.snap")).unwrap();
        assert!(!has_js(&classify(&path, bytes).1));
    }
    for name in ["case.snap.bak", "snap", "other.txt", "case.snap/data"] {
        assert!(!has_js(
            &classify(&RelativePath::parse(Path::new(name)).unwrap(), ORIGINAL).1
        ));
    }
    for (bytes, language, evidence) in [
        (
            b"#!/usr/bin/env python3\ndef retained():\n    return 1\n".as_slice(),
            "python",
            LanguageEvidence::Shebang,
        ),
        (
            b"#!/usr/bin/env bash\nretained() { :; }\n".as_slice(),
            "bash",
            LanguageEvidence::Shebang,
        ),
        (
            b"pub struct Unit;\n".as_slice(),
            "rust",
            LanguageEvidence::Content,
        ),
    ] {
        let (_, signals) = classify(
            &RelativePath::parse(Path::new("legacy.snap")).unwrap(),
            bytes,
        );
        assert!(
            signals
                .iter()
                .any(|signal| signal.language == language && signal.evidence == evidence)
        );
        assert!(!has_js(&signals));
    }
    let capability = language_capabilities()
        .iter()
        .find(|row| row.language == "javascript")
        .unwrap();
    assert_eq!(capability.suffixes, [".cjs", ".js", ".jsx", ".mjs"]);
    assert!(capability.detectors.contains(&"content"));
}

#[test]
fn snapshot_prefix_is_a_bounded_language_hint_and_never_a_whole_body_certificate() {
    let path = RelativePath::parse(Path::new("case.snap")).unwrap();
    assert!(ORIGINAL.len() > MAX_CLASSIFICATION_BYTES);
    assert!(has_js(
        &classify_validated_prefix(
            &path,
            &ORIGINAL[..MAX_CLASSIFICATION_BYTES],
            true,
            false,
            true
        )
        .1
    ));
    assert!(!has_js(
        &classify_validated_prefix(&path, &HEADER[..HEADER.len() - 1], true, false, true).1
    ));
    assert!(!has_js(
        &classify_validated_prefix(&path, HEADER, true, false, true).1
    ));
    assert!(has_js(
        &classify_validated_prefix(&path, HEADER, false, false, true).1
    ));
    assert!(!has_js(
        &classify_validated_prefix(&path, ORIGINAL, false, false, false).1
    ));
    let mut outside = vec![b' '; MAX_CLASSIFICATION_BYTES];
    outside.extend_from_slice(HEADER);
    assert!(!has_js(&classify(&path, &outside).1));
}

#[test]
fn snapshot_discovery_preserves_raw_encodings_configuration_and_conflict_refusal() {
    let temporary = local_tempdir();
    write_fixture(&temporary, "original.snap", ORIGINAL);
    let text = "// Vitest Snapshot v1, https://vitest.dev/guide/snapshot.html\nexports[`key 1`] = `λ😀`;\n";
    let mut le = vec![0xff, 0xfe];
    le.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
    let mut be = vec![0xfe, 0xff];
    be.extend(text.encode_utf16().flat_map(u16::to_be_bytes));
    let mut bom = vec![0xef, 0xbb, 0xbf];
    bom.extend_from_slice(text.as_bytes());
    for (name, bytes) in [
        ("le.snap", le.as_slice()),
        ("be.snap", be.as_slice()),
        ("bom.snap", bom.as_slice()),
        ("forced.snap", ORIGINAL),
    ] {
        write_fixture(&temporary, name, bytes);
    }
    write_fixture(&temporary, "unknown.snap", b"unclassified snapshot data\n");
    write_fixture(&temporary, "binary.snap", b"\0binary");
    let config = ConfigSnapshot::resolve(&[ConfigLayer { source: ConfigSource::User, contents: "version='1.3'\n[extensions.source-languages]\nversion='1.0'\ncritical=true\n[extensions.source-languages.data.paths]\n'forced.snap'='json'\n" }]).unwrap();
    let root = fixture_root(&temporary, b"snapshot-physical-source");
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
    for (name, bytes, encoding) in [
        ("original.snap", ORIGINAL, "utf-8"),
        ("le.snap", le.as_slice(), "utf-16le"),
        ("be.snap", be.as_slice(), "utf-16be"),
        ("bom.snap", bom.as_slice(), "utf-8"),
    ] {
        let input = found
            .manifest
            .inputs
            .iter()
            .find(|row| row.path == name)
            .unwrap();
        assert_eq!(input.encoding, encoding);
        assert_eq!(input.content_hash, content_hash(bytes));
        assert_eq!(found.snapshots[&input.file].content(), bytes);
        assert_eq!(
            javascript_snapshot_content_language(input),
            Some("javascript")
        );
        let mut conflict = input.clone();
        conflict.language_signals.push(LanguageSignal {
            language: "rust".to_owned(),
            evidence: LanguageEvidence::Context,
        });
        assert_eq!(javascript_snapshot_content_language(&conflict), None);
        conflict.language_signals.last_mut().unwrap().evidence = LanguageEvidence::Manifest;
        assert_eq!(
            javascript_snapshot_content_language(&conflict),
            Some("javascript")
        );
    }
    let forced = found
        .manifest
        .inputs
        .iter()
        .find(|row| row.path == "forced.snap")
        .unwrap();
    assert!(
        forced
            .language_signals
            .iter()
            .any(|signal| signal.language == "json"
                && signal.evidence == LanguageEvidence::Configuration)
    );
    assert_eq!(javascript_snapshot_content_language(forced), None);
    assert_eq!(
        javascript_snapshot_content_language(
            found
                .manifest
                .inputs
                .iter()
                .find(|row| row.path == "unknown.snap")
                .unwrap()
        ),
        None
    );
    assert!(
        found
            .manifest
            .exclusions
            .iter()
            .any(|row| row.path == "binary.snap" && row.reason == ExclusionReason::Binary)
    );
}

#[test]
fn snapshot_hint_preserves_source_byte_and_cancellation_admission() {
    let temporary = local_tempdir();
    write_fixture(&temporary, "original.snap", ORIGINAL);
    let root = fixture_root(&temporary, b"snapshot-byte-admission");
    let policy = DiscoveryPolicy::build(Vec::new(), true).unwrap();
    let exact = DiscoveryLimits::new(100, 16, u64::try_from(ORIGINAL.len()).unwrap(), 100).unwrap();
    let found = discover_manifest_streaming(&root, &config(), &policy, exact, &Cancellation::new())
        .unwrap();
    assert_eq!(found.inputs.len(), 1);
    assert!(has_js(&found.inputs[0].language_signals));
    let short =
        DiscoveryLimits::new(100, 16, u64::try_from(ORIGINAL.len() - 1).unwrap(), 100).unwrap();
    assert_eq!(
        discover_manifest_streaming(&root, &config(), &policy, short, &Cancellation::new())
            .unwrap()
            .exclusions[0]
            .reason,
        ExclusionReason::Oversized
    );
    let cancellation = Cancellation::new();
    cancellation.cancel(CancellationReason::ClientRequest);
    assert!(matches!(
        discover_manifest_streaming(&root, &config(), &policy, exact, &cancellation),
        Err(DiscoveryError::Cancelled(_))
    ));
}
