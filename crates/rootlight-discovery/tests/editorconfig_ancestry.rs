//! Capability-confined fixtures for presence, absence and reuse of EditorConfig inputs.
//! The expected directory chains come from authored fixture paths and bytes.

use std::{fs, path::Path};

use rootlight_cancel::Cancellation;
use rootlight_config::ConfigSnapshot;
use rootlight_discovery::{
    DiscoveryError, DiscoveryLimits, DiscoveryPolicy, EditorConfigDiscovery,
    EditorConfigObservation::{self, Absent, Admitted, Unavailable, Unobserved},
    EditorConfigUnavailable::{Excluded, Link},
    IncrementalDiscoveryContext, ManifestReconcileInputs, correlate_incremental_discovery,
    discover_and_reconcile_with_editorconfig, discover_incremental,
    discover_manifest_with_editorconfig,
};
use rootlight_ids::{FactId, content_hash, derive_repository};
use rootlight_incremental::ReconcileMode;
use rootlight_vfs::{RelativePath, RepositoryRoot};
use tempfile::{TempDir, tempdir_in};

fn fixture() -> (TempDir, RepositoryRoot, ConfigSnapshot, DiscoveryPolicy) {
    let temporary = tempdir_in(std::env::current_dir().unwrap()).unwrap();
    let root = RepositoryRoot::open(
        derive_repository(b"editorconfig-ancestors").id(),
        temporary.path(),
    )
    .unwrap();
    let config = ConfigSnapshot::resolve(&[]).unwrap();
    let policy = DiscoveryPolicy::build(Vec::new(), false).unwrap();
    (temporary, root, config, policy)
}

fn relative(path: &str) -> RelativePath {
    RelativePath::parse(Path::new(path)).unwrap()
}

fn ancestry(
    observed: &EditorConfigDiscovery,
    path: &str,
) -> Vec<(String, EditorConfigObservation)> {
    observed
        .ancestry(&relative(path))
        .map(|(path, slot)| (path.to_owned(), slot))
        .collect()
}

fn limits(maximum_entries: usize) -> DiscoveryLimits {
    DiscoveryLimits::new(maximum_entries, 16, 1024 * 1024, 100).unwrap()
}

#[test]
fn ordered_ancestors_bind_nested_unset_and_respect_the_registered_root() {
    let (temporary, _, config, policy) = fixture();
    let path = temporary.path().join("repository");
    fs::create_dir_all(path.join("pkg/deep")).unwrap();
    fs::create_dir_all(path.join("sibling")).unwrap();
    fs::write(
        temporary.path().join(".editorconfig"),
        b"[*]\nindent_size = 8\n",
    )
    .unwrap();
    let root =
        RepositoryRoot::open(derive_repository(b"editorconfig-inner-root").id(), &path).unwrap();
    let outer = b"root = true\n[*]\nindent_size = 2\n";
    let inner = b"[deep/*.md]\nindent_size = unset\n";
    fs::write(path.join(".editorconfig"), outer).unwrap();
    fs::write(path.join("pkg/.editorconfig"), inner).unwrap();
    fs::write(path.join("pkg/deep/example.md"), b"nested\n").unwrap();
    fs::write(path.join("sibling/example.md"), b"sibling\n").unwrap();
    let clean = discover_manifest_with_editorconfig(
        &root,
        &config,
        &policy,
        limits(100),
        &Cancellation::new(),
    )
    .unwrap();
    let outer_authority = Admitted {
        file: root.file_id(&relative(".editorconfig")),
        content_hash: content_hash(outer),
    };
    let inner_authority = Admitted {
        file: root.file_id(&relative("pkg/.editorconfig")),
        content_hash: content_hash(inner),
    };
    assert_eq!(
        ancestry(clean.editorconfig(), "pkg/deep/example.md"),
        vec![
            (String::new(), outer_authority),
            ("pkg".to_owned(), inner_authority),
            ("pkg/deep".to_owned(), Absent),
        ]
    );
    assert_eq!(
        ancestry(clean.editorconfig(), "sibling/example.md"),
        vec![
            (String::new(), outer_authority),
            ("sibling".to_owned(), Absent)
        ]
    );
}

#[test]
fn ignored_config_presence_invalidates_noop_even_when_admitted_files_match() {
    let (temporary, root, config, policy) = fixture();
    fs::create_dir(temporary.path().join("pkg")).unwrap();
    fs::write(
        temporary.path().join("pkg/example.md"),
        b"ignored config control\n",
    )
    .unwrap();
    fs::write(temporary.path().join(".gitignore"), b"/pkg/.editorconfig\n").unwrap();
    let cancellation = Cancellation::new();
    let context = IncrementalDiscoveryContext::new(
        config.hash(),
        FactId::from_bytes([7; 20]),
        content_hash(b"editorconfig-reconcile"),
    );
    let (prior_discovery, prior) = discover_and_reconcile_with_editorconfig(
        &root,
        &config,
        ManifestReconcileInputs::new(None, context),
        &policy,
        limits(100),
        &cancellation,
        |_| {},
    )
    .unwrap();
    let reconcile = || {
        discover_incremental(
            &root,
            Some(prior.baseline()),
            context,
            &policy,
            ReconcileMode::Normal,
            limits(100),
            &cancellation,
        )
        .unwrap()
    };
    assert!(reconcile().permits_editorconfig_reuse(Some(prior_discovery.editorconfig())));
    assert!(!reconcile().permits_editorconfig_reuse(None));

    fs::write(
        temporary.path().join("pkg/.editorconfig"),
        b"[*.md]\nindent_size = unset\n",
    )
    .unwrap();
    let observed = reconcile();
    assert!(observed.changes().is_empty());
    assert!(!observed.permits_editorconfig_reuse(Some(prior_discovery.editorconfig())));
    assert_eq!(
        ancestry(observed.editorconfig().unwrap(), "pkg/example.md"),
        vec![
            (String::new(), Absent),
            ("pkg".to_owned(), Unavailable(Excluded))
        ]
    );
    let clean =
        discover_manifest_with_editorconfig(&root, &config, &policy, limits(100), &cancellation)
            .unwrap();
    let joined = correlate_incremental_discovery(
        &observed,
        Some(prior.baseline()),
        context,
        &clean,
        limits(100),
        &cancellation,
    )
    .unwrap();
    assert_eq!(joined.editorconfig(), Some(clean.editorconfig()));
    assert!(reconcile().permits_editorconfig_reuse(joined.editorconfig()));
    assert!(
        clean
            .into_parts()
            .0
            .inputs
            .iter()
            .all(|input| input.path != "pkg/.editorconfig")
    );

    fs::remove_file(temporary.path().join("pkg/.editorconfig")).unwrap();
    let restored = reconcile();
    assert_eq!(
        restored.editorconfig(),
        Some(prior_discovery.editorconfig())
    );
    assert!(!restored.permits_editorconfig_reuse(joined.editorconfig()));
    let clean_restored =
        discover_manifest_with_editorconfig(&root, &config, &policy, limits(100), &cancellation)
            .unwrap();
    assert!(matches!(
        correlate_incremental_discovery(
            &observed,
            Some(prior.baseline()),
            context,
            &clean_restored,
            limits(100),
            &cancellation
        ),
        Err(DiscoveryError::IncrementalDrift)
    ));
}

#[test]
fn a_bounded_directory_prefix_cannot_establish_absence() {
    let (temporary, root, config, policy) = fixture();
    fs::write(temporary.path().join("!first.md"), b"first file\n").unwrap();
    fs::write(
        temporary.path().join(".editorconfig"),
        b"[*]\nindent_size = 4\n",
    )
    .unwrap();
    let scan = discover_manifest_with_editorconfig(
        &root,
        &config,
        &policy,
        limits(1),
        &Cancellation::new(),
    )
    .unwrap();
    assert_eq!(
        ancestry(scan.editorconfig(), "!first.md"),
        vec![(String::new(), Unobserved)]
    );
    let (manifest, _) = scan.into_parts();
    assert!(!manifest.coverage.complete);
    assert_eq!(manifest.inputs.len(), 1);
    assert_eq!(manifest.inputs[0].path, "!first.md");
}

#[test]
#[cfg(any(unix, windows))]
fn a_linked_config_is_known_unavailable_without_admitting_the_target() {
    let (temporary, root, config, policy) = fixture();
    let link = temporary.path().join(".editorconfig");
    let outside = tempdir_in(temporary.path().parent().unwrap()).unwrap();
    let target = outside.path().join(".editorconfig");
    fs::write(&target, b"[*]\nindent_size = 8\n").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&target, &link).unwrap();
    #[cfg(windows)]
    std::os::windows::fs::symlink_file(&target, &link).unwrap();
    fs::write(temporary.path().join("file.md"), b"linked config control\n").unwrap();
    let scan = discover_manifest_with_editorconfig(
        &root,
        &config,
        &policy,
        limits(100),
        &Cancellation::new(),
    )
    .unwrap();
    assert_eq!(
        ancestry(scan.editorconfig(), "file.md"),
        vec![(String::new(), Unavailable(Link))]
    );
    let (manifest, _) = scan.into_parts();
    assert!(manifest.coverage.complete);
    assert_eq!(manifest.inputs.len(), 1);
    assert_eq!(manifest.inputs[0].path, "file.md");
}
