//! Slang discovery preserves source identity across native shader dialects.
//! A suffix registers a source route without claiming host or native acceptance.

use super::*;

#[test]
fn slang_suffix_keeps_declared_identity_for_both_source_dialects() {
    for (path, source) in [
        (
            "shader.slang",
            b"[shader(\"compute\")] void main() {}".as_slice(),
        ),
        ("VIEW.SLANG", b"#version 450\nvoid main() {}".as_slice()),
    ] {
        assert_eq!(extension_language(path), Some("slang"));
        let (_, signals) = classify(&RelativePath::parse(Path::new(path)).unwrap(), source);
        assert!(
            signals.iter().any(|signal| signal.language == "slang"
                && signal.evidence == LanguageEvidence::Extension)
        );
        assert!(
            !signals
                .iter()
                .any(|signal| signal.evidence == LanguageEvidence::Extension
                    && matches!(signal.language.as_str(), "glsl" | "hlsl"))
        );
    }
}

#[test]
fn slang_does_not_relabel_shader_suffix_neighbors_or_register_native_aliases() {
    for path in [
        "shader.slang.bak",
        "shader.slang.hlsl",
        "shader.glsl",
        "shader.hlsl",
        "shader.comp",
        "shader.slangi",
    ] {
        assert_ne!(extension_language(path), Some("slang"), "{path}");
    }
    assert_eq!(canonical_language("slang"), Some("slang"));
    for alias in ["shader.slang", "glsl", "hlsl", "shader-slang"] {
        assert_ne!(canonical_language(alias), Some("slang"));
    }
}

#[test]
fn slang_capability_has_only_its_reviewed_suffix_and_detectors() {
    let capability = language_capabilities()
        .iter()
        .find(|entry| entry.language == "slang")
        .unwrap();
    assert_eq!(capability.suffixes, &[".slang"]);
    assert!(capability.aliases.is_empty());
    assert_eq!(capability.detectors, &["extension", "configuration"]);
    assert_eq!(capability.maximum_tier, "tier_d");
    assert_eq!(capability.analyzers, &["treesitter"]);
}
