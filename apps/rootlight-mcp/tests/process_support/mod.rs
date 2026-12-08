//! Shared operating-system boundaries for real-process MCP tests.

#[cfg(unix)]
use std::fs;
use std::{
    thread,
    time::{Duration, Instant},
};

use serde_json::Value;

/// Verifies one exact symbol followed by distinct source-only evidence for its file.
#[allow(dead_code, reason = "not every process test performs a locate query")]
pub(crate) fn assert_symbol_and_source_matches(matches: &[Value]) {
    assert_eq!(matches.len(), 2);
    assert!(matches[0]["symbol_id"].is_string());
    assert!(matches[1]["symbol_id"].is_null());
    assert_eq!(matches[1]["kind"], "file");
    assert_eq!(matches[1]["file_id"], matches[0]["file_id"]);
    assert_eq!(matches[1]["path"], matches[0]["path"]);
    assert!(matches[0]["source_ref"].is_object());
    assert!(matches[1]["source_ref"].is_object());
    for field in ["repository", "generation", "content_hash"] {
        assert_eq!(
            matches[1]["source_ref"][field],
            matches[0]["source_ref"][field]
        );
    }
}

#[allow(
    dead_code,
    reason = "each integration test compiles this shared module independently"
)]
const MAX_BUSY_ATTEMPTS: u16 = 256;
#[allow(
    dead_code,
    reason = "each integration test compiles this shared module independently"
)]
const MAX_BUSY_WAIT: Duration = Duration::from_secs(30);

/// Creates a private fixture root with a portable authenticated-endpoint path.
pub(crate) fn private_process_tempdir(_prefix: &str) -> tempfile::TempDir {
    #[cfg(target_os = "macos")]
    let fixture = {
        // Keep authenticated Unix endpoints within macOS `sun_path`.
        tempfile::Builder::new()
            .prefix(_prefix)
            .tempdir_in("/private/tmp")
            .expect("isolated process fixture is available")
    };
    #[cfg(not(target_os = "macos"))]
    let fixture = tempfile::tempdir().expect("isolated process fixture is available");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;

        fs::set_permissions(fixture.path(), fs::Permissions::from_mode(0o700))
            .expect("process fixture permissions are private");
    }
    fixture
}

/// Replays a process-test setup call only when the public contract permits it.
#[allow(
    dead_code,
    reason = "not every integration test performs a setup tool call"
)]
pub(crate) fn retry_transient_busy(request_id: &str, mut call: impl FnMut(&str) -> Value) -> Value {
    retry_setup(|attempt| {
        let response = call(&format!("{request_id}-attempt-{attempt}"));
        let error = &response["result"]["structuredContent"]["error"];
        let retry_after_ms = (error["code"] == "BUSY" && error["retryable"] == true)
            .then(|| error["retry_after_ms"].as_u64().unwrap_or(25));
        (response, retry_after_ms)
    })
}

/// Returns the last setup response when its retry policy or time budget is exhausted.
pub(crate) fn retry_setup<T>(mut call: impl FnMut(u16) -> (T, Option<u64>)) -> T {
    let deadline = Instant::now()
        .checked_add(MAX_BUSY_WAIT)
        .expect("bounded process-test deadline is representable");
    for attempt in 1..=MAX_BUSY_ATTEMPTS {
        let (response, retry_after_ms) = call(attempt);
        let now = Instant::now();
        let Some(delay) = retry_after_ms else {
            return response;
        };
        if attempt == MAX_BUSY_ATTEMPTS || now >= deadline {
            return response;
        }
        thread::sleep(
            Duration::from_millis(delay.clamp(1, 1_000))
                .min(deadline.saturating_duration_since(now)),
        );
    }
    unreachable!("bounded retry loop always returns")
}

/// Selects the Cargo profile that produces siblings beside the supplied binary.
///
/// Cargo stores the `dev` profile in `debug`; custom profiles retain their output
/// directory name. This reads only the path and never starts Cargo or probes files.
///
/// # Panics
/// Panics if the binary path has no named parent profile directory.
#[allow(
    dead_code,
    reason = "each integration test compiles this shared module independently"
)]
pub(crate) fn cargo_profile_for_binary(binary: &std::path::Path) -> &std::ffi::OsStr {
    let directory = binary
        .parent()
        .and_then(std::path::Path::file_name)
        .expect("process binary has a named Cargo profile directory");
    if directory == std::ffi::OsStr::new("debug") {
        std::ffi::OsStr::new("dev")
    } else {
        directory
    }
}
