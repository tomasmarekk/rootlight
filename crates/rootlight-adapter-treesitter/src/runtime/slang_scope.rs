//! Keep the owned Slang scanner contract alive through each native parse.
//! External scanner work and native parser progress have independent finite caps.

use rootlight_adapter_sdk::{AdapterError, SinkError};
use rootlight_cancel::Cancellation;
use tree_sitter_slang::{CancellationProbe, ScannerRefusal, ScannerScope};

use super::provider_failure;

pub(crate) const SCANNER_CONTRACT_IDENTITY: &str = tree_sitter_slang::SCANNER_CONTRACT_IDENTITY;

struct OwnedCancellation(Cancellation);

impl CancellationProbe for OwnedCancellation {
    fn is_cancelled(&self) -> bool {
        self.0.check().is_err()
    }
}

pub(crate) struct Scope(ScannerScope<OwnedCancellation>);

pub(crate) fn begin(cancel: &Cancellation, credit: usize) -> Result<Scope, AdapterError> {
    cancel.check()?;
    let credit = u64::try_from(credit.min(2_000_000))
        .map_err(|_| provider_failure("slang-scanner-work-range"))?;
    ScannerScope::begin(OwnedCancellation(cancel.clone()), credit)
        .map(Scope)
        .map_err(|status| map(status, cancel))
}

pub(crate) fn finish(scope: Scope, cancel: &Cancellation) -> Result<(), AdapterError> {
    let result = scope.0.finish();
    cancel.check()?;
    result.map_err(|status| map(status, cancel))
}

fn map(status: ScannerRefusal, cancel: &Cancellation) -> AdapterError {
    match status {
        ScannerRefusal::Allocation => SinkError::AllocationFailed.into(),
        ScannerRefusal::MalformedState => provider_failure("slang-scanner-malformed-state"),
        ScannerRefusal::UnsupportedDelimiter => {
            provider_failure("slang-scanner-delimiter-unavailable")
        }
        ScannerRefusal::WorkLimit => provider_failure("slang-scanner-work-limit"),
        ScannerRefusal::ScopeMissing => provider_failure("slang-scanner-scope-missing"),
        ScannerRefusal::ScopeConflict => provider_failure("slang-scanner-scope-conflict"),
        ScannerRefusal::CallbackPanicked => provider_failure("slang-scanner-callback-panicked"),
        ScannerRefusal::Cancelled => cancel.check().err().map_or_else(
            || provider_failure("slang-scanner-cancel-status"),
            Into::into,
        ),
        ScannerRefusal::StatusAbi(_) => provider_failure("slang-scanner-status-abi"),
    }
}
