//! Lossless transport for bounded, repeated compiler lookup observations.
//! Typed ingress and retained evidence readers share the same logical trace contract.

use std::collections::HashSet;
use std::fmt;
use std::marker::PhantomData;

use serde::de::{Error as _, IgnoredAny, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

/// Maximum number of literal host lookups in a capture.
pub const MAX_TYPESCRIPT_PROGRAM_LITERAL_LOOKUPS: usize = 100_000;
/// Maximum number of logical host lookups in an interned capture.
pub const MAX_TYPESCRIPT_PROGRAM_INTERNED_LOOKUPS: usize = 131_072;
/// Maximum compact JSON byte length of the logically expanded lookup array.
pub const MAX_TYPESCRIPT_PROGRAM_EXPANDED_LOOKUP_BYTES: usize = 32 * 1024 * 1024;

/// Checks a colon-bearing spelling for a negative virtual project existence probe.
///
/// The caller must separately require a known-absent file or directory lookup
/// and verify its origin and evidence. This path cannot identify a source file.
#[must_use]
pub fn is_typescript_negative_virtual_lookup_path(path: &str) -> bool {
    path.len() <= 4097
        && path.contains(':')
        && path
            .strip_prefix("/__rootlight_project__/")
            .is_some_and(|suffix| {
                !suffix.contains('\\')
                    && !suffix.chars().any(char::is_control)
                    && suffix.split('/').all(|part| {
                        !matches!(part, "" | "." | "..")
                            && !matches!(part.as_bytes(), [drive, b':', ..] if drive.is_ascii_alphabetic())
                    })
            })
}

/// Opt-in representation for a compiler lookup trace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TypeScriptProgramLookupEncoding {
    /// Complete lookup rows stored once in first-use order.
    Interned,
}

/// Observed compiler-host operation; the driver provides no ambient host fallback.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TypeScriptProgramLookupOperation {
    /// Immutable file content lookup.
    ReadFile,
    /// File occupancy lookup.
    FileExists,
    /// Directory occupancy lookup.
    DirectoryExists,
    /// Immediate directory enumeration.
    GetDirectories,
    /// Configuration-driven source enumeration.
    ReadDirectory,
    /// Virtual path canonicalization without following host filesystem links.
    Realpath,
}

/// Capture availability, deliberately separating missing admission from known absence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TypeScriptProgramLookupOutcome {
    /// The immutable capture attests availability for the requested operation.
    Present,
    /// The captured inventory or an exact package witness establishes scoped absence.
    KnownAbsent,
    /// The requested environment is outside the admitted inventory.
    NotAdmitted,
}

/// Availability evidence distinct from the original project and compiler maps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TypeScriptProgramLookupOrigin {
    /// Availability derives from explicitly supplied package data or witnesses.
    PackageContext,
}

/// One ordered host lookup with optional exact positive file identity.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramLookup {
    /// Actual host operation.
    pub operation: TypeScriptProgramLookupOperation,
    /// Virtual absolute path; root directory probes may use the root itself.
    pub path: String,
    /// Availability relative to the admitted capture.
    pub outcome: TypeScriptProgramLookupOutcome,
    /// Exact captured input identity; absent for directories and occupancy-only file probes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_hash: Option<String>,
    /// Separate context origin when an explicit witness determines availability.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<TypeScriptProgramLookupOrigin>,
    /// Exact echoed package inventory seal for every context-derived lookup.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_digest: Option<String>,
    /// Checked package text seal, present only for a positive captured-file lookup.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

/// An interned lookup row whose optional values must be omitted when absent.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramInternedLookupRow {
    operation: TypeScriptProgramLookupOperation,
    path: String,
    outcome: TypeScriptProgramLookupOutcome,
    #[serde(default, deserialize_with = "present_value")]
    content_hash: Option<String>,
    #[serde(default, deserialize_with = "present_value")]
    origin: Option<TypeScriptProgramLookupOrigin>,
    #[serde(default, deserialize_with = "present_value")]
    context_digest: Option<String>,
    #[serde(default, deserialize_with = "present_value")]
    sha256: Option<String>,
}

fn present_value<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

/// Deserializes a compact lookup dictionary or position array within its absolute cap.
///
/// # Errors
/// Rejects malformed elements and arrays that exceed the compact lookup limit.
pub fn deserialize_typescript_program_lookup_array<'de, D, T>(
    deserializer: D,
) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct BoundedLookupArray<T>(PhantomData<T>);

    impl<'de, T: Deserialize<'de>> Visitor<'de> for BoundedLookupArray<T> {
        type Value = Vec<T>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a bounded typescript lookup array")
        }

        fn visit_seq<S: SeqAccess<'de>>(self, mut sequence: S) -> Result<Vec<T>, S::Error> {
            let maximum = MAX_TYPESCRIPT_PROGRAM_INTERNED_LOOKUPS;
            let mut values = Vec::new();
            while values.len() < maximum {
                let Some(value) = sequence.next_element()? else {
                    return Ok(values);
                };
                values.try_reserve(1).map_err(S::Error::custom)?;
                values.push(value);
            }
            if sequence.next_element::<IgnoredAny>()?.is_some() {
                return Err(S::Error::invalid_length(maximum + 1, &self));
            }
            Ok(values)
        }
    }

    deserializer.deserialize_seq(BoundedLookupArray(PhantomData))
}

impl From<TypeScriptProgramInternedLookupRow> for TypeScriptProgramLookup {
    fn from(row: TypeScriptProgramInternedLookupRow) -> Self {
        let TypeScriptProgramInternedLookupRow {
            operation,
            path,
            outcome,
            content_hash,
            origin,
            context_digest,
            sha256,
        } = row;
        Self {
            operation,
            path,
            outcome,
            content_hash,
            origin,
            context_digest,
            sha256,
        }
    }
}

/// A canonical dictionary and its ordered logical lookup positions.
#[derive(Debug)]
pub struct TypeScriptProgramInternedLookups {
    rows: Vec<TypeScriptProgramLookup>,
    positions: Vec<u32>,
    expanded_bytes: usize,
}

/// Failure to construct an interned lookup trace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TypeScriptProgramLookupTraceError {
    /// The dictionary or its first-use ordering is invalid.
    #[error("noncanonical typescript lookup trace")]
    Shape,
    /// A logical-count, expanded-byte, or allocation bound was exceeded.
    #[error("typescript lookup trace exceeds its bounds")]
    Limit,
    /// The caller cancelled validation.
    #[error("typescript lookup trace validation cancelled")]
    Cancelled,
}

impl TypeScriptProgramInternedLookups {
    /// Checks dictionary uniqueness, first-use order, and the complete logical budget.
    ///
    /// # Errors
    /// Rejects duplicate or unreferenced rows, invalid positions, exceeded limits,
    /// and a cancellation signaled by `cancelled`.
    pub fn new(
        rows: Vec<TypeScriptProgramInternedLookupRow>,
        positions: Vec<u32>,
        logical_limit: usize,
        mut cancelled: impl FnMut() -> bool,
    ) -> Result<Self, TypeScriptProgramLookupTraceError> {
        use TypeScriptProgramLookupTraceError::{Cancelled, Limit, Shape};

        if cancelled() {
            return Err(Cancelled);
        }
        if logical_limit == 0
            || logical_limit > MAX_TYPESCRIPT_PROGRAM_INTERNED_LOOKUPS
            || positions.len() > logical_limit
        {
            return Err(Limit);
        }
        if rows.len() > positions.len() {
            return Err(Shape);
        }
        let mut normalized = Vec::new();
        normalized
            .try_reserve_exact(rows.len())
            .map_err(|_| Limit)?;
        normalized.extend(rows.into_iter().map(TypeScriptProgramLookup::from));
        let mut sizes = Vec::new();
        sizes
            .try_reserve_exact(normalized.len())
            .map_err(|_| Limit)?;
        let mut unique = HashSet::new();
        unique.try_reserve(normalized.len()).map_err(|_| Limit)?;
        for row in &normalized {
            if cancelled() {
                return Err(Cancelled);
            }
            if !unique.insert(row) {
                return Err(Shape);
            }
            sizes.push(serde_json::to_vec(row).map_err(|_| Shape)?.len());
        }
        let mut expanded_bytes = 2_usize;
        let mut next_new = 0;
        for (position, ordinal) in positions.iter().enumerate() {
            if cancelled() {
                return Err(Cancelled);
            }
            let index = usize::try_from(*ordinal).map_err(|_| Shape)?;
            let size = *sizes.get(index).ok_or(Shape)?;
            if index > next_new {
                return Err(Shape);
            }
            next_new += usize::from(index == next_new);
            expanded_bytes = expanded_bytes
                .checked_add(size + usize::from(position != 0))
                .filter(|&bytes| bytes <= MAX_TYPESCRIPT_PROGRAM_EXPANDED_LOOKUP_BYTES)
                .ok_or(Limit)?;
        }
        if next_new != normalized.len() {
            return Err(Shape);
        }
        Ok(Self {
            rows: normalized,
            positions,
            expanded_bytes,
        })
    }

    /// Returns the number of logical observations, including repeated positions.
    #[must_use]
    pub fn len(&self) -> usize {
        self.positions.len()
    }

    /// Returns whether this trace has no logical observations.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.positions.is_empty()
    }

    /// Returns the exact complete dictionary after canonical validation.
    #[must_use]
    pub fn rows(&self) -> &[TypeScriptProgramLookup] {
        &self.rows
    }

    /// Returns the checked dictionary ordinal at each original position.
    #[must_use]
    pub fn positions(&self) -> &[u32] {
        &self.positions
    }

    /// Returns the compact JSON size of the expanded lookup array, with delimiters.
    #[must_use]
    pub const fn expanded_bytes(&self) -> usize {
        self.expanded_bytes
    }

    /// Visits every original logical position without duplicating dictionary rows.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = &TypeScriptProgramLookup> {
        self.positions
            .iter()
            .map(|&index| &self.rows[index as usize])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lookup(path: &str) -> TypeScriptProgramInternedLookupRow {
        serde_json::from_value(serde_json::json!({
            "operation": "file_exists", "path": path, "outcome": "known_absent"
        }))
        .unwrap()
    }

    #[test]
    fn interned_lookup_trace_preserves_order_and_charges_repeats() {
        let trace = TypeScriptProgramInternedLookups::new(
            vec![lookup("/one"), lookup("/two")],
            vec![0, 0, 1, 0],
            4,
            || false,
        )
        .unwrap();
        let rows = trace.iter().collect::<Vec<_>>();
        assert_eq!(
            rows.iter().map(|row| row.path.as_str()).collect::<Vec<_>>(),
            ["/one", "/one", "/two", "/one"]
        );
        assert_eq!(
            trace.expanded_bytes(),
            serde_json::to_vec(&rows).unwrap().len()
        );
        assert_eq!(trace.positions(), [0, 0, 1, 0]);
        assert_eq!(trace.rows().len(), 2);
        assert_eq!(trace.len(), 4);
    }

    #[test]
    fn interned_lookup_trace_rejects_noncanonical_rows_and_positions() {
        let issue = TypeScriptProgramLookupTraceError::Shape;
        for (rows, positions) in [
            (vec![lookup("/one"), lookup("/one")], vec![0, 1]),
            (vec![lookup("/one"), lookup("/two")], vec![1, 0]),
            (vec![lookup("/one"), lookup("/two")], vec![0, 0]),
            (vec![lookup("/one")], vec![u32::MAX]),
        ] {
            assert_eq!(
                TypeScriptProgramInternedLookups::new(rows, positions, 2, || false).unwrap_err(),
                issue
            );
        }
        for invalid in [
            r#"{"operation":"file_exists","path":"/x","path":"/y","outcome":"known_absent"}"#,
            r#"{"operation":"file_exists","path":"/x","outcome":"known_absent","content_hash":null}"#,
            r#"{"operation":"file_exists","path":"/x","outcome":"known_absent","index":0}"#,
        ] {
            assert!(serde_json::from_str::<TypeScriptProgramInternedLookupRow>(invalid).is_err());
        }
    }

    #[test]
    fn interned_lookup_trace_checks_bytes_counts_and_cancellation_before_expansion() {
        use TypeScriptProgramLookupTraceError::{Cancelled, Limit};
        assert_eq!(
            TypeScriptProgramInternedLookups::new(vec![lookup("/x")], vec![0, 0], 1, || false)
                .unwrap_err(),
            Limit
        );
        let long = lookup(&"x".repeat(4096));
        assert_eq!(
            TypeScriptProgramInternedLookups::new(vec![long], vec![0; 8192], 8192, || false)
                .unwrap_err(),
            Limit
        );
        let mut checks = 0;
        let error =
            TypeScriptProgramInternedLookups::new(vec![lookup("/x")], vec![0, 0], 2, || {
                checks += 1;
                checks == 3
            })
            .unwrap_err();
        assert_eq!(error, Cancelled);
    }

    #[test]
    fn interned_lookup_deserialization_caps_array_length() {
        #[derive(Deserialize)]
        struct Positions(
            #[serde(deserialize_with = "deserialize_typescript_program_lookup_array")] Vec<u32>,
        );

        let maximum = MAX_TYPESCRIPT_PROGRAM_INTERNED_LOOKUPS;
        let mut positions = vec![0_u32; maximum];
        let decoded: Positions =
            serde_json::from_slice(&serde_json::to_vec(&positions).unwrap()).unwrap();
        assert_eq!(decoded.0.len(), maximum);
        positions.push(0);
        assert!(
            serde_json::from_slice::<Positions>(&serde_json::to_vec(&positions).unwrap()).is_err()
        );
    }

    #[test]
    fn negative_virtual_lookup_path_is_confined_to_canonical_project_paths() {
        assert!(is_typescript_negative_virtual_lookup_path(
            "/__rootlight_project__/node_modules/node:fs/promises.d.ts"
        ));
        for invalid in [
            "/node:fs",
            "/__rootlight_project__/node:fs/../secret",
            "/__rootlight_project__//node:fs",
            "/__rootlight_project__/node:fs\\private",
            "/__rootlight_project__/node:fs/\u{0085}",
            "/__rootlight_project__/tmp/C:drive_relative.ts",
            "/__rootlight_tool__/lib/node:fs.d.ts",
            "/__rootlight_project__/ordinary.ts",
        ] {
            assert!(
                !is_typescript_negative_virtual_lookup_path(invalid),
                "{invalid:?}"
            );
        }
    }
}
