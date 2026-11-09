//! Svelte discovery preserves the host file and exact suffix boundary.
//! Embedded body language does not replace the component's language identity.

use super::*;

#[test]
fn svelte_suffix_keeps_component_host_identity() {
    for path in ["View.svelte", "src/components/VIEW.SVELTE"] {
        assert_eq!(extension_language(path), Some("svelte"));
        let (_, signals) = classify(
            &RelativePath::parse(Path::new(path)).unwrap(),
            b"<script lang=\"ts\">const value: number = 1;</script><Panel>{value}</Panel>",
        );
        assert!(
            signals.iter().any(|signal| signal.language == "svelte"
                && signal.evidence == LanguageEvidence::Extension)
        );
    }
}

#[test]
fn svelte_detection_does_not_claim_suffix_neighbors_or_other_hosts() {
    for path in [
        "View.svelte.bak",
        "View.svelte.ts",
        "View.vue",
        "View.astro",
        "View.html",
        "View.ts",
    ] {
        assert_ne!(extension_language(path), Some("svelte"), "{path}");
    }
    assert_eq!(canonical_language("svelte"), Some("svelte"));
    for alias in ["source.svelte", "vue", "html", "typescript"] {
        assert_ne!(canonical_language(alias), Some("svelte"));
    }
}

#[test]
fn svelte_capability_advertises_only_reviewed_host_detectors() {
    let capability = language_capabilities()
        .iter()
        .find(|entry| entry.language == "svelte")
        .unwrap();
    assert_eq!(capability.suffixes, &[".svelte"]);
    assert!(capability.aliases.is_empty());
    assert_eq!(capability.detectors, &["extension", "configuration"]);
    assert_eq!(capability.maximum_tier, "tier_d");
    assert_eq!(capability.analyzers, &["treesitter"]);
}
