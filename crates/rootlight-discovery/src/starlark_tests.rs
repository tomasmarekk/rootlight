//! Checks Starlark suffix and Bazel filename routing without host evaluation.
//! Recognition selects a source profile; it does not certify Bazel execution.

use super::{canonical_language, extension_language, filename_language, language_capabilities};

#[test]
fn starlark_suffixes_select_a_distinct_source_profile() {
    for path in [
        "defs.bzl",
        "src/DEFS.BZL",
        "build/BUILD.bazel",
        "src\\MODULE.bazel",
    ] {
        assert_eq!(extension_language(path), Some("starlark"), "{path}");
    }
    for path in [
        "defs.bzl.bak",
        "build.bazel.txt",
        ".bazelrc",
        ".bazelignore",
        "defs.star",
        "defs.sky",
    ] {
        assert_eq!(extension_language(path), None, "{path}");
    }
    assert_eq!(extension_language("module.py"), Some("python"));
}

#[test]
fn bazel_filename_routing_uses_exact_source_basenames() {
    for name in [
        "BUILD",
        "BUILD.bazel",
        "WORKSPACE",
        "WORKSPACE.bazel",
        "MODULE.bazel",
    ] {
        for path in [
            name.to_string(),
            format!("src/{name}"),
            format!("src\\{name}"),
        ] {
            assert_eq!(filename_language(&path), Some("starlark"), "{path}");
        }
    }
    for path in [
        "build",
        "workspace",
        "BUILD.txt",
        "WORKSPACE.backup",
        "BUILD/source",
        "WORKSPACE\\source",
        "MODULE.bazel.in",
    ] {
        assert_eq!(filename_language(path), None, "{path}");
    }
}

#[test]
fn starlark_capability_advertises_only_its_declared_routes() {
    let capability = language_capabilities()
        .iter()
        .find(|entry| entry.language == "starlark")
        .unwrap();
    assert_eq!(capability.suffixes, [".bazel", ".bzl"]);
    assert_eq!(capability.aliases, ["bazel", "skylark"]);
    assert_eq!(
        capability.detectors,
        ["extension", "filename", "configuration"]
    );
    assert_eq!(capability.analyzers, ["treesitter"]);
    for name in ["starlark", "bazel", "skylark"] {
        assert_eq!(canonical_language(name), Some("starlark"));
    }
    assert_eq!(canonical_language("python"), Some("python"));
    assert_eq!(canonical_language("starlark-python"), None);
}
