//! Repository-relative EditorConfig inputs observed during no-follow discovery.
//! A complete directory observation supplies negative evidence independently of
//! the admission of any source files in that directory.

use std::{collections::BTreeMap, ffi::OsStr, sync::Arc};

use rootlight_cancel::Cancellation;
use rootlight_ids::{ContentHash, FileId, RepositoryId, content_hash};
use rootlight_vfs::{DirectoryEntry, EntryKind, RelativePath, RepositoryRoot};

use crate::{DiscoveryError, DiscoveryPolicy, ScopedIgnores, child_path};

mod codec;
pub use codec::{EditorConfigEvidenceError, MAX_EDITORCONFIG_EVIDENCE_BYTES};

pub(crate) const NAME: &str = ".editorconfig";

/// What discovery can establish at one exact repository-relative config slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EditorConfigObservation {
    /// The directory observation was unavailable or its bounded prefix missed the slot.
    Unobserved,
    /// A complete directory observation found no entry named `.editorconfig`.
    Absent,
    /// An admitted regular source can be joined to its verified bytes by these identities.
    Admitted {
        /// Repository-scoped file identity for this exact candidate path.
        file: FileId,
        /// Actual-byte hash from the corresponding discovery scan.
        content_hash: ContentHash,
    },
    /// A config entry was seen, but discovery could not authorize its content.
    Unavailable(EditorConfigUnavailable),
}

/// Why a directory entry cannot supply effective settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EditorConfigUnavailable {
    /// Discovery policy excluded a regular file.
    Excluded,
    /// The no-follow VFS observed a symlink or reparse point.
    Link,
    /// The entry is neither a regular file nor a link.
    NonRegular,
    /// The entry exceeded the inherited discovery file limit.
    Oversized,
    /// The directory entry did not yield a stable regular-file identity.
    Unreadable,
    /// A regular candidate was observed without corresponding admitted source bytes.
    NotAdmitted,
}

/// Directory evidence from one discovery of a particular repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditorConfigDiscovery {
    repository: RepositoryId,
    directories: Arc<BTreeMap<ContentHash, EditorConfigObservation>>,
}

impl EditorConfigDiscovery {
    /// Returns the repository that owns the observed directory identities.
    #[must_use]
    pub const fn repository(&self) -> RepositoryId {
        self.repository
    }

    /// Returns the inspected config slots from the repository root to the target's
    /// immediate parent. The empty path is the repository root. The caller must
    /// authenticate the target against the same source inventory.
    pub fn ancestry<'a>(
        &'a self,
        path: &'a RelativePath,
    ) -> impl Iterator<Item = (&'a str, EditorConfigObservation)> + 'a {
        let display = path.as_str();
        let directory_ends =
            std::iter::once(0).chain(display.match_indices('/').map(|(end, _)| end));
        path.ancestor_identity_prefixes()
            .zip(directory_ends)
            .map(move |(identity, end)| {
                let observation = self
                    .directories
                    .get(&content_hash(identity))
                    .copied()
                    .unwrap_or(EditorConfigObservation::Unobserved);
                (&display[..end], observation)
            })
    }

    pub(crate) fn agrees_with_clean(
        &self,
        clean: &Self,
        complete: bool,
        cancellation: &Cancellation,
    ) -> Result<bool, DiscoveryError> {
        if self.repository != clean.repository
            || complete && self.directories.len() != clean.directories.len()
        {
            return Ok(false);
        }
        for (directory, observed) in &*clean.directories {
            cancellation.check()?;
            let matches = self.directories.get(directory).is_some_and(|candidate| {
                candidate == observed
                    || matches!(
                        (candidate, observed),
                        (
                            EditorConfigObservation::Admitted { .. },
                            EditorConfigObservation::Unavailable(
                                EditorConfigUnavailable::NotAdmitted
                            )
                        )
                    )
            });
            if !matches {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

pub(crate) enum DirectorySlot {
    Candidate(FileId),
    Known(EditorConfigObservation),
}

#[derive(Default)]
pub(crate) struct EditorConfigScan {
    directories: BTreeMap<ContentHash, DirectorySlot>,
}

impl EditorConfigScan {
    pub(crate) fn observe(
        &mut self,
        directory: Option<&RelativePath>,
        entries: &[DirectoryEntry],
        complete: bool,
        classify: impl FnOnce(&RelativePath, &DirectoryEntry) -> DirectorySlot,
    ) -> Result<(), DiscoveryError> {
        let name = OsStr::new(NAME);
        let slot = if let Some(entry) = entries.iter().find(|entry| entry.name == name) {
            classify(&child_path(directory, &entry.name)?, entry)
        } else if complete {
            DirectorySlot::Known(EditorConfigObservation::Absent)
        } else {
            return Ok(());
        };
        let identity = content_hash(directory.map_or(&[], RelativePath::identity_bytes));
        self.directories.insert(identity, slot);
        Ok(())
    }

    pub(crate) fn finish(
        self,
        repository: RepositoryId,
        config_files: impl IntoIterator<Item = (FileId, ContentHash)>,
        cancellation: &Cancellation,
    ) -> Result<EditorConfigDiscovery, DiscoveryError> {
        let mut admitted = BTreeMap::new();
        for (file, hash) in config_files {
            cancellation.check()?;
            admitted.insert(file, hash);
        }
        let mut directories = BTreeMap::new();
        for (directory, slot) in self.directories {
            cancellation.check()?;
            let observation = match slot {
                DirectorySlot::Known(observation) => observation,
                DirectorySlot::Candidate(file) => admitted.get(&file).map_or(
                    EditorConfigObservation::Unavailable(EditorConfigUnavailable::NotAdmitted),
                    |&content_hash| EditorConfigObservation::Admitted { file, content_hash },
                ),
            };
            directories.insert(directory, observation);
        }
        Ok(EditorConfigDiscovery {
            repository,
            directories: Arc::new(directories),
        })
    }
}

pub(crate) fn classify(
    root: &RepositoryRoot,
    policy: &DiscoveryPolicy,
    scoped_ignores: &ScopedIgnores,
    maximum_file_bytes: u64,
    path: &RelativePath,
    entry: &DirectoryEntry,
) -> DirectorySlot {
    let reason = match entry.kind {
        EntryKind::Link => EditorConfigUnavailable::Link,
        EntryKind::Directory | EntryKind::Special => EditorConfigUnavailable::NonRegular,
        EntryKind::File => {
            let decision = policy.decision_with_scoped_ignores(path, false, scoped_ignores);
            if decision.excluded && !decision.included {
                EditorConfigUnavailable::Excluded
            } else if entry.metadata.length > maximum_file_bytes {
                EditorConfigUnavailable::Oversized
            } else if entry.metadata.volume.is_none() || entry.metadata.file_index.is_none() {
                EditorConfigUnavailable::Unreadable
            } else {
                return DirectorySlot::Candidate(root.file_id(path));
            }
        }
    };
    DirectorySlot::Known(EditorConfigObservation::Unavailable(reason))
}
