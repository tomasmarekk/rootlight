//! Offline command-planning regressions for process-test sibling builds.
//!
//! These cases require the requested profile to produce the binary that the
//! process fixture will select; they never start Cargo or a product executable.

mod process_support;

use std::{ffi::OsStr, path::Path, process::Command};

#[test]
fn sibling_builds_select_the_profile_of_the_executed_binary() {
    for (mcp, expected_profile, expected_daemon) in [
        (
            "source-owned-target/debug/rootlight-mcp",
            "dev",
            "source-owned-target/debug/rootlight-daemon",
        ),
        (
            "source-owned-target/release/rootlight-mcp",
            "release",
            "source-owned-target/release/rootlight-daemon",
        ),
        (
            "source-owned-target/qualification/rootlight-mcp",
            "qualification",
            "source-owned-target/qualification/rootlight-daemon",
        ),
        (
            "source tree/target/unoptimized-ci/rootlight-mcp",
            "unoptimized-ci",
            "source tree/target/unoptimized-ci/rootlight-daemon",
        ),
    ] {
        let binary = Path::new(mcp);
        let mut build = Command::new("cargo");
        build
            .arg("build")
            .arg("--profile")
            .arg(process_support::cargo_profile_for_binary(binary));
        assert_eq!(
            build.get_args().collect::<Vec<_>>(),
            [
                OsStr::new("build"),
                OsStr::new("--profile"),
                OsStr::new(expected_profile),
            ],
            "sibling {expected_daemon} must be produced by the requested profile",
        );
        assert_eq!(
            binary.with_file_name("rootlight-daemon"),
            Path::new(expected_daemon),
            "runtime sibling selection must retain the exact profile directory",
        );
    }
}

#[test]
fn an_existing_debug_sibling_does_not_satisfy_a_release_build() {
    let fixture = process_support::private_process_tempdir("rl-profile-");
    let debug = fixture.path().join("debug");
    let release = fixture.path().join("release");
    std::fs::create_dir(&debug).expect("debug directory is created");
    std::fs::create_dir(&release).expect("release directory is created");
    std::fs::write(debug.join("rootlight-daemon"), b"wrong-profile artifact")
        .expect("different-profile artifact is written");
    let mcp = release.join("rootlight-mcp");
    assert_eq!(
        process_support::cargo_profile_for_binary(&mcp),
        OsStr::new("release"),
    );
    assert!(debug.join("rootlight-daemon").is_file());
    assert!(
        !mcp.with_file_name("rootlight-daemon").exists(),
        "the fixture must not mistake a built debug sibling for the release sibling",
    );
}
