//! Jsonnet and library suffixes share one dedicated language capability.

use super::*;

#[test]
fn jsonnet_suffixes_keep_dedicated_identity_and_source_spelling() {
    for path in [
        "written.jsonnet",
        "lib/util.libsonnet",
        "WRITTEN.JSONNET",
        "LIB.LIBSONNET",
    ] {
        assert_eq!(extension_language(path), Some("jsonnet"));
        let (_, signals) = classify(
            &RelativePath::parse(Path::new(path)).unwrap(),
            b"local value = 1; value",
        );
        assert!(
            signals.iter().any(|signal| signal.language == "jsonnet"
                && signal.evidence == LanguageEvidence::Extension)
        );
    }
    for path in [
        "written.jsonnet.bak",
        "written.libsonnet.json",
        "written.json",
        "written.jsonc",
        "written.jrsonnet",
    ] {
        assert_ne!(extension_language(path), Some("jsonnet"), "{path}");
    }
    assert_eq!(canonical_language("jsonnet"), Some("jsonnet"));
    for name in ["json", "jsonc", "javascript", "jrsonnet", "libsonnet"] {
        assert_ne!(canonical_language(name), Some("jsonnet"));
    }
}

#[test]
fn jsonnet_advertises_both_exact_suffixes_without_an_invented_alias() {
    let capability = language_capabilities()
        .iter()
        .find(|entry| entry.language == "jsonnet")
        .unwrap();
    assert_eq!(capability.suffixes, &[".jsonnet", ".libsonnet"]);
    assert!(capability.aliases.is_empty());
    assert_eq!(capability.detectors, &["extension", "configuration"]);
    assert_eq!(capability.maximum_tier, "tier_d");
    assert_eq!(capability.analyzers, &["treesitter"]);
    assert_eq!(language_capabilities().len(), 147);
    assert_eq!(
        language_capabilities()
            .iter()
            .map(|entry| entry.aliases.len())
            .sum::<usize>(),
        35
    );
}
