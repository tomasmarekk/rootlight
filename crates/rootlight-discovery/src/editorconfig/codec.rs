//! Canonical encoding for generation-bound EditorConfig directory evidence.
//! Unobserved slots are represented by the absence of a row.

use std::{collections::BTreeMap, io, sync::Arc};

use rootlight_cancel::{Cancellation, Cancelled};
use rootlight_ids::{ContentHash, FileId, RepositoryId};

use super::{EditorConfigDiscovery, EditorConfigObservation, EditorConfigUnavailable};
use crate::MAX_DISCOVERY_ENTRIES;

const PREFIX: &[u8] = b"rootlight.editorconfig-directory-evidence/1\0";
const MAX_ROWS: usize = MAX_DISCOVERY_ENTRIES + 1;
const HEADER_BYTES: usize = PREFIX.len() + 16 + 4;
const ROW_BYTES: usize = 32 + 1;
const ADMITTED_BYTES: usize = 20 + 32;

/// Maximum canonical encoding size for one bounded directory traversal.
pub const MAX_EDITORCONFIG_EVIDENCE_BYTES: usize =
    HEADER_BYTES + MAX_ROWS * (ROW_BYTES + ADMITTED_BYTES);

/// Failure to encode or restore canonical EditorConfig evidence.
#[derive(Debug, thiserror::Error)]
pub enum EditorConfigEvidenceError {
    /// A version, directory row, length, or repository identity was invalid.
    #[error("invalid editorconfig directory evidence")]
    Invalid,
    /// Encoding could not be written to the supplied destination.
    #[error("editorconfig evidence write failed")]
    Write(#[from] io::Error),
    /// The operation was cancelled before verifying the complete table.
    #[error(transparent)]
    Cancelled(#[from] Cancelled),
}

impl EditorConfigDiscovery {
    /// Hashes the same canonical bytes used for persisted directory evidence.
    ///
    /// # Errors
    ///
    /// Rejects cancellation or evidence outside the canonical encoding limits.
    pub fn evidence_hash(
        &self,
        cancellation: &Cancellation,
    ) -> Result<ContentHash, EditorConfigEvidenceError> {
        let mut hasher = blake3::Hasher::new();
        self.write_evidence(&mut hasher, cancellation)?;
        Ok(ContentHash::from_bytes(*hasher.finalize().as_bytes()))
    }

    /// Writes this repository's directory evidence in canonical versioned form.
    ///
    /// # Errors
    ///
    /// Rejects an invalid or over-limit table, cancellation, or destination I/O
    /// failure. The writer may have accepted partial evidence on error.
    pub fn write_evidence(
        &self,
        mut writer: impl io::Write,
        cancellation: &Cancellation,
    ) -> Result<(), EditorConfigEvidenceError> {
        cancellation.check()?;
        let directory_count = self.directories.len();
        if directory_count > MAX_ROWS {
            return Err(EditorConfigEvidenceError::Invalid);
        }
        let directory_count =
            u32::try_from(directory_count).map_err(|_| EditorConfigEvidenceError::Invalid)?;
        writer.write_all(PREFIX)?;
        writer.write_all(self.repository.as_bytes())?;
        writer.write_all(&directory_count.to_be_bytes())?;
        for (directory, observation) in &*self.directories {
            cancellation.check()?;
            writer.write_all(directory.as_bytes())?;
            match observation {
                EditorConfigObservation::Unobserved => {
                    return Err(EditorConfigEvidenceError::Invalid);
                }
                EditorConfigObservation::Absent => writer.write_all(&[0])?,
                EditorConfigObservation::Admitted { file, content_hash } => {
                    writer.write_all(&[1])?;
                    writer.write_all(file.as_bytes())?;
                    writer.write_all(content_hash.as_bytes())?;
                }
                EditorConfigObservation::Unavailable(reason) => {
                    writer.write_all(&[match reason {
                        EditorConfigUnavailable::Excluded => 2,
                        EditorConfigUnavailable::Link => 3,
                        EditorConfigUnavailable::NonRegular => 4,
                        EditorConfigUnavailable::Oversized => 5,
                        EditorConfigUnavailable::Unreadable => 6,
                        EditorConfigUnavailable::NotAdmitted => 7,
                    }])?
                }
            }
        }
        cancellation.check()?;
        Ok(())
    }

    /// Restores canonical directory evidence for the selected repository.
    ///
    /// The caller must authenticate the encoded bytes against the selected
    /// generation's commitment before using the restored directory observations.
    ///
    /// # Errors
    ///
    /// Rejects unsupported versions, invalid rows, foreign repository identity,
    /// trailing or truncated data, excess input size, and cancellation.
    pub fn restore_evidence(
        encoded: &[u8],
        repository: RepositoryId,
        cancellation: &Cancellation,
    ) -> Result<Self, EditorConfigEvidenceError> {
        cancellation.check()?;
        if encoded.len() > MAX_EDITORCONFIG_EVIDENCE_BYTES {
            return Err(EditorConfigEvidenceError::Invalid);
        }
        let mut encoded = encoded
            .strip_prefix(PREFIX)
            .ok_or(EditorConfigEvidenceError::Invalid)?;
        if RepositoryId::from_bytes(read(&mut encoded)?) != repository {
            return Err(EditorConfigEvidenceError::Invalid);
        }
        let directory_count = usize::try_from(u32::from_be_bytes(read(&mut encoded)?))
            .map_err(|_| EditorConfigEvidenceError::Invalid)?;
        if directory_count > MAX_ROWS || directory_count > encoded.len() / ROW_BYTES {
            return Err(EditorConfigEvidenceError::Invalid);
        }
        let mut directories = BTreeMap::new();
        let mut previous = None;
        for _ in 0..directory_count {
            cancellation.check()?;
            let directory = ContentHash::from_bytes(read(&mut encoded)?);
            if previous.is_some_and(|previous| previous >= directory) {
                return Err(EditorConfigEvidenceError::Invalid);
            }
            let [tag] = read(&mut encoded)?;
            let observation = match tag {
                0 => EditorConfigObservation::Absent,
                1 => EditorConfigObservation::Admitted {
                    file: FileId::from_bytes(read(&mut encoded)?),
                    content_hash: ContentHash::from_bytes(read(&mut encoded)?),
                },
                2 => EditorConfigObservation::Unavailable(EditorConfigUnavailable::Excluded),
                3 => EditorConfigObservation::Unavailable(EditorConfigUnavailable::Link),
                4 => EditorConfigObservation::Unavailable(EditorConfigUnavailable::NonRegular),
                5 => EditorConfigObservation::Unavailable(EditorConfigUnavailable::Oversized),
                6 => EditorConfigObservation::Unavailable(EditorConfigUnavailable::Unreadable),
                7 => EditorConfigObservation::Unavailable(EditorConfigUnavailable::NotAdmitted),
                _ => return Err(EditorConfigEvidenceError::Invalid),
            };
            directories.insert(directory, observation);
            previous = Some(directory);
        }
        cancellation.check()?;
        if !encoded.is_empty() {
            return Err(EditorConfigEvidenceError::Invalid);
        }
        Ok(Self {
            repository,
            directories: Arc::new(directories),
        })
    }
}

fn read<const N: usize>(source: &mut &[u8]) -> Result<[u8; N], EditorConfigEvidenceError> {
    let (front, tail) = source
        .split_first_chunk()
        .ok_or(EditorConfigEvidenceError::Invalid)?;
    *source = tail;
    Ok(*front)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evidence_round_trips_only_the_exact_versioned_repository_table() {
        let repository = RepositoryId::from_bytes([3; 16]);
        let directories = BTreeMap::from([
            (
                ContentHash::from_bytes([1; 32]),
                EditorConfigObservation::Absent,
            ),
            (
                ContentHash::from_bytes([2; 32]),
                EditorConfigObservation::Admitted {
                    file: FileId::from_bytes([9; 20]),
                    content_hash: ContentHash::from_bytes([4; 32]),
                },
            ),
            (
                ContentHash::from_bytes([3; 32]),
                EditorConfigObservation::Unavailable(EditorConfigUnavailable::Excluded),
            ),
        ]);
        let evidence = EditorConfigDiscovery {
            repository,
            directories: Arc::new(directories),
        };
        let cancellation = Cancellation::new();
        let mut encoded = Vec::new();
        evidence
            .write_evidence(&mut encoded, &cancellation)
            .unwrap();
        let restored =
            EditorConfigDiscovery::restore_evidence(&encoded, repository, &cancellation).unwrap();
        assert_eq!(restored, evidence);
        let mut reencoded = Vec::new();
        restored
            .write_evidence(&mut reencoded, &cancellation)
            .unwrap();
        assert_eq!(reencoded, encoded);
        assert!(
            EditorConfigDiscovery::restore_evidence(
                &encoded,
                RepositoryId::from_bytes([4; 16]),
                &cancellation,
            )
            .is_err()
        );
        assert!(
            EditorConfigDiscovery::restore_evidence(
                &encoded[..encoded.len() - 1],
                repository,
                &cancellation,
            )
            .is_err()
        );
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert!(
            EditorConfigDiscovery::restore_evidence(&trailing, repository, &cancellation).is_err()
        );
        let mut alias = encoded.clone();
        alias[HEADER_BYTES + ROW_BYTES..HEADER_BYTES + ROW_BYTES + 32].fill(1);
        assert!(
            EditorConfigDiscovery::restore_evidence(&alias, repository, &cancellation).is_err()
        );
        let mut future_version = encoded;
        future_version[PREFIX.len() - 2] = b'2';
        assert!(
            EditorConfigDiscovery::restore_evidence(&future_version, repository, &cancellation)
                .is_err()
        );
    }
}
