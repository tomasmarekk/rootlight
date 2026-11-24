//! Versioned protobuf wire contracts for local Rootlight process boundaries.
//!
//! Generated messages are checked in during the protocol generation workflow so ordinary builds never
//! require network access or a protobuf compiler.

#![forbid(unsafe_code)]

pub mod adapter_contract;
mod graph;

pub use graph::{
    GraphPageError, MAX_GRAPH_AGGREGATE_EDGES, MAX_GRAPH_AGGREGATE_NODES,
    MAX_GRAPH_DICTIONARY_BYTES, MAX_GRAPH_DICTIONARY_ENTRIES, MAX_GRAPH_PAGE_BYTES,
    MAX_GRAPH_PAGE_EDGES, MAX_GRAPH_PAGE_NODES, MAX_GRAPH_STRING_BYTES, UI_GRAPH_SCHEMA_VERSION,
    seal_graph_page, validate_graph_page,
};

/// Generated messages compiled from the checked protocol sources.
pub mod generated;

/// Canonical descriptor set for compatibility tooling and reflection-free checks.
pub const FILE_DESCRIPTOR_SET: &[u8] =
    include_bytes!("../../../schemas/generated/protobuf/rootlight.desc");

/// Earliest daemon protocol accepted by the current client and server.
///
/// Protocol 1.0 remains a frozen wire-compatibility baseline, but it predates
/// authenticated operation submission and cannot satisfy the current contract.
pub const MINIMUM_PROTOCOL_MINOR: u32 = 1;
/// Latest daemon protocol implemented by the current client and server.
pub const CURRENT_PROTOCOL_MINOR: u32 = 33;
/// Current production protocol contract version.
pub const PROTOCOL_VERSION: &str = "1.33";
/// First daemon protocol carrying generation-bound effective EditorConfig queries.
pub const SOURCE_EDITORCONFIG_PROTOCOL_MINOR: u32 = 33;
/// Capability negotiated for whole-file EditorConfig requests.
pub const SOURCE_EDITORCONFIG_CAPABILITY: &str = "source.editorconfig.v1";
/// First daemon protocol carrying operation-bound repository index receipts.
pub const INDEX_COMPLETION_SUMMARY_PROTOCOL_MINOR: u32 = 32;
/// First protocol carrying complete exact-source retained occurrence queries.
pub const CODE_OCCURRENCES_PROTOCOL_MINOR: u32 = 31;
/// First protocol carrying authenticated aggregate recovery on source reads.
pub const AGGREGATE_SOURCE_RECOVERY_PROTOCOL_MINOR: u32 = 30;
/// First protocol requiring complete-or-error installed capability support archives.
pub const COMPLETE_SUPPORT_LANGUAGE_TABLE_PROTOCOL_MINOR: u32 = 29;
/// First daemon protocol preserving omitted source verification deadlines.
pub const SOURCE_VERIFICATION_DURATION_PROTOCOL_MINOR: u32 = 28;
/// First daemon protocol carrying generation-pinned literal source matching.
pub const SOURCE_FIND_PROTOCOL_MINOR: u32 = 27;
/// Maximum UTF-8 query bytes for exact literal source matching.
pub const MAX_SOURCE_FIND_LITERAL_BYTES: usize = 64 * 1024;
/// Maximum forward physical-byte scan allowance for one source-find page.
pub const MAX_SOURCE_FIND_SCAN_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum requested match-reference count for one source-find page.
pub const MAX_SOURCE_FIND_MATCHES: u32 = 1024;
/// Default requested match-reference count for one source-find page.
pub const DEFAULT_SOURCE_FIND_MATCHES: u32 = 128;
/// First daemon protocol carrying resident source-prefix metadata quotes.
pub const SOURCE_TEXT_PREFIX_METADATA_QUOTE_PROTOCOL_MINOR: u32 = 26;
/// Supported cumulative source-prefix metadata bound policy.
pub const SOURCE_TEXT_PREFIX_METADATA_QUOTE_POLICY_VERSION: u32 = 1;
/// First daemon protocol carrying separately bounded lossless text prefixes.
pub const LOSSLESS_SOURCE_TEXT_PREFIX_PROTOCOL_MINOR: u32 = 25;
/// First daemon protocol carrying lossless text with physical source encoding.
pub const LOSSLESS_SOURCE_TEXT_PROTOCOL_MINOR: u32 = 24;
/// First daemon protocol carrying optional generation-bound language coverage.
pub const LANGUAGE_COVERAGE_PROJECTION_PROTOCOL_MINOR: u32 = 23;
/// First daemon protocol carrying source-bound conditional-activity assessments.
pub const CONDITIONAL_ACTIVITY_PROTOCOL_MINOR: u32 = 22;
/// First daemon protocol separating indexed extracted sources from physical inputs.
pub const EXTRACTED_SOURCE_COUNTS_PROTOCOL_MINOR: u32 = 20;
/// First daemon protocol carrying whole-container origins on locate and source results.
pub const EXTRACTED_SOURCE_ORIGIN_PROTOCOL_MINOR: u32 = 19;
/// First daemon protocol that applies explicit locate kind unions before paging.
pub const CODE_LOCATE_KIND_FILTER_PROTOCOL_MINOR: u32 = 18;
/// Maximum raw kind labels admitted in one locate union.
pub const MAX_CODE_LOCATE_KINDS: usize = 64;
/// Maximum bytes in one raw locate kind label.
pub const MAX_CODE_LOCATE_KIND_BYTES: usize = 128;

/// Checks canonical sorted unique raw kind labels at the transport boundary.
///
/// An empty union is valid and matches nothing; an absent union is represented
/// separately by the optional wire message. Unknown canonical labels are valid.
#[must_use]
pub fn valid_code_locate_kind_filter(kinds: &[String]) -> bool {
    kinds.len() <= MAX_CODE_LOCATE_KINDS
        && kinds.windows(2).all(|pair| pair[0] < pair[1])
        && kinds.iter().all(|kind| {
            !kind.is_empty()
                && kind.len() <= MAX_CODE_LOCATE_KIND_BYTES
                && kind
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
        })
}

/// Validates retained physical and extracted file counts against admitted discovery.
#[must_use]
pub fn valid_repository_index_source_counts(
    discovered_inputs: u64,
    indexed_files: u64,
    extracted_files: u64,
) -> bool {
    indexed_files
        .checked_sub(extracted_files)
        .is_some_and(|physical| {
            physical <= discovered_inputs && (physical != 0 || extracted_files == 0)
        })
}

/// Validates bounded, source-free index diagnostics in their canonical order.
#[must_use]
pub fn valid_repository_index_diagnostics(
    diagnostics: &[generated::daemon::v1::RepositoryIndexDiagnostic],
) -> bool {
    diagnostics.len() <= 100
        && diagnostics
            .windows(2)
            .all(|pair| (&pair[0].code, &pair[0].message) < (&pair[1].code, &pair[1].message))
        && diagnostics.iter().all(|diagnostic| {
            !diagnostic.code.is_empty()
                && diagnostic.code.len() <= 128
                && diagnostic.code.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b':')
                })
                && !diagnostic.message.is_empty()
                && diagnostic.message.len() <= 1_024
                && diagnostic.message.bytes().all(|byte| {
                    byte.is_ascii_lowercase()
                        || byte.is_ascii_digit()
                        || matches!(byte, b' ' | b'-')
                })
        })
}

/// Schema version for a complete effective first-slice request budget.
pub const FIRST_SLICE_EFFECTIVE_BUDGET_SCHEMA_VERSION: u32 = 1;
/// Hard transport admission maximum for logical rows.
pub const MAX_FIRST_SLICE_BUDGET_ROWS: u64 = 1_000_000;
/// Hard transport admission maximum for traversed edges.
pub const MAX_FIRST_SLICE_BUDGET_EDGES: u64 = 1_000_000;
/// Hard transport admission maximum for returned results.
pub const MAX_FIRST_SLICE_BUDGET_RESULTS: u64 = 10_000;
/// Hard transport admission maximum for returned source bytes.
pub const MAX_FIRST_SLICE_BUDGET_SOURCE_BYTES: u64 = 512 * 1024;
/// Hard transport admission maximum for serialized JSON bytes.
pub const MAX_FIRST_SLICE_BUDGET_JSON_BYTES: u64 = 4 * 1024 * 1024;
/// Hard transport admission maximum for conservative estimated tokens.
pub const MAX_FIRST_SLICE_BUDGET_ESTIMATED_TOKENS: u64 = 4 * 1024 * 1024;
/// Hard transport admission maximum for owned response memory.
pub const MAX_FIRST_SLICE_BUDGET_MEMORY_BYTES: u64 = 128 * 1024 * 1024;
/// Hard transport admission maximum for query duration.
pub const MAX_FIRST_SLICE_BUDGET_DURATION_MICROS: u64 = 10_000_000;
/// Hard transport admission maximum for traversal depth.
pub const MAX_FIRST_SLICE_BUDGET_DEPTH: u64 = 16;
/// Hard transport admission maximum for returned paths.
pub const MAX_FIRST_SLICE_BUDGET_PATHS: u64 = 1_000;
/// Hard transport admission maximum for one dead-code classification label.
pub const MAX_CODE_DEAD_CLASSIFICATION_BYTES: usize = 64;
/// Hard transport admission maximum for `code.locate` language filters.
pub const MAX_CODE_LOCATE_LANGUAGES: usize = 32;
/// Hard transport admission maximum for one canonical language filter.
pub const MAX_CODE_LOCATE_LANGUAGE_BYTES: usize = 64;

#[cfg(test)]
mod tests {
    use prost::Message;
    use prost_types::FileDescriptorSet;

    use super::*;

    #[test]
    fn descriptor_contains_only_versioned_protocol_packages() {
        let descriptor = FileDescriptorSet::decode(FILE_DESCRIPTOR_SET)
            .expect("checked descriptor set is valid protobuf");
        let packages: Vec<_> = descriptor
            .file
            .iter()
            .filter_map(|file| file.package.as_deref())
            .collect();

        assert_eq!(
            packages,
            [
                "rootlight.common.v1",
                "rootlight.ui.graph.v1",
                "rootlight.daemon.v1",
                "rootlight.adapter.v1",
            ]
        );
        assert!(descriptor.file.iter().all(|file| file.service.is_empty()));
    }

    #[test]
    fn locate_kind_filter_presence_round_trips_without_changing_legacy_wire_bytes() {
        use generated::daemon::v1::{CodeLocateKindFilter, CodeLocateRequest};
        let absent = CodeLocateRequest::default();
        assert!(absent.encode_to_vec().is_empty());
        for kinds in [vec![], vec!["file".to_owned(), "function".to_owned()]] {
            let present = CodeLocateRequest {
                kind_filter: Some(CodeLocateKindFilter { kinds }),
                ..CodeLocateRequest::default()
            };
            assert_ne!(present.encode_to_vec(), absent.encode_to_vec());
            assert_eq!(
                CodeLocateRequest::decode(present.encode_to_vec().as_slice()).unwrap(),
                present
            );
        }
    }

    #[test]
    fn locate_kind_filter_admission_is_canonical_and_bounded() {
        assert!(valid_code_locate_kind_filter(&[]));
        assert!(valid_code_locate_kind_filter(&[
            "file".to_owned(),
            "future_kind".to_owned()
        ]));
        for kinds in [
            vec!["".to_owned()],
            vec!["Function".to_owned()],
            vec!["a\n".to_owned()],
            vec!["méthod".to_owned()],
            vec!["a".repeat(129)],
            vec!["file".to_owned(); 2],
            vec!["method".to_owned(), "file".to_owned()],
            (1..=65).map(|n| "a".repeat(n)).collect(),
        ] {
            assert!(!valid_code_locate_kind_filter(&kinds));
        }
        assert!(valid_code_locate_kind_filter(
            &(1..=64).map(|n| "a".repeat(n)).collect::<Vec<_>>()
        ));
    }

    #[test]
    fn generated_messages_round_trip_unknown_additive_fields() {
        let mut encoded = generated::common::v1::ContractVersion {
            major: 1,
            minor: CURRENT_PROTOCOL_MINOR,
        }
        .encode_to_vec();
        encoded.extend_from_slice(&[0x98, 0x06, 0x07]);

        let decoded = generated::common::v1::ContractVersion::decode(encoded.as_slice())
            .expect("unknown protobuf field is skipped");
        assert_eq!(decoded.major, 1);
        assert_eq!(decoded.minor, CURRENT_PROTOCOL_MINOR);
    }

    #[test]
    fn conditional_activity_is_additive_and_never_active_by_default() {
        use generated::daemon::v1 as daemon;
        #[derive(Clone, PartialEq, Message)]
        struct LegacyLocate {
            #[prost(uint64, tag = "4")]
            matched_candidates: u64,
        }
        #[derive(Clone, PartialEq, Message)]
        struct LegacySource {
            #[prost(uint64, tag = "4")]
            total_source_bytes: u64,
        }
        let absent_locate = daemon::CodeLocateResponse {
            matched_candidates: 7,
            ..Default::default()
        };
        let absent_source = daemon::SourceReadResponse {
            total_source_bytes: 11,
            ..Default::default()
        };
        assert_eq!(
            absent_locate.encode_to_vec(),
            LegacyLocate {
                matched_candidates: 7
            }
            .encode_to_vec()
        );
        assert_eq!(
            absent_source.encode_to_vec(),
            LegacySource {
                total_source_bytes: 11
            }
            .encode_to_vec()
        );
        let assessment = daemon::ConditionalActivityAssessment {
            result_index: 0,
            basis: daemon::ConditionalActivityBasis::ReturnedRange as i32,
            activity: daemon::ConditionalActivityState::Unproven as i32,
            reason: Some(daemon::ConditionalActivityReason::NoInventory as i32),
            ..Default::default()
        };
        let locate = daemon::CodeLocateResponse {
            conditional_activity: vec![assessment.clone()],
            ..absent_locate
        };
        let source = daemon::SourceReadResponse {
            conditional_activity: vec![assessment],
            ..absent_source
        };
        assert_eq!(
            daemon::CodeLocateResponse::decode(locate.encode_to_vec().as_slice()).unwrap(),
            locate
        );
        assert_eq!(
            daemon::SourceReadResponse::decode(source.encode_to_vec().as_slice()).unwrap(),
            source
        );
        assert_eq!(
            LegacyLocate::decode(locate.encode_to_vec().as_slice())
                .unwrap()
                .matched_candidates,
            7
        );
        assert_eq!(
            LegacySource::decode(source.encode_to_vec().as_slice())
                .unwrap()
                .total_source_bytes,
            11
        );
        assert_eq!(
            daemon::ConditionalActivityAssessment::default().activity,
            daemon::ConditionalActivityState::Unspecified as i32
        );
        assert_ne!(daemon::ConditionalActivityState::Active as i32, 0);
        let only_locate = daemon::CodeLocateResponse {
            conditional_activity: locate.conditional_activity,
            ..Default::default()
        }
        .encode_to_vec();
        let only_source = daemon::SourceReadResponse {
            conditional_activity: source.conditional_activity,
            ..Default::default()
        }
        .encode_to_vec();
        assert_eq!(only_locate[0], 0x42);
        assert_eq!(only_source[0], 0x3a);
    }

    #[test]
    fn lossless_source_text_fields_are_additive_and_legacy_bytes_are_conserved() {
        use generated::daemon::v1 as daemon;
        #[derive(Clone, PartialEq, Message)]
        struct LegacyChunk {
            #[prost(string, tag = "7")]
            content: String,
            #[prost(enumeration = "daemon::SourceReadEncoding", tag = "11")]
            encoding: i32,
            #[prost(bytes = "vec", tag = "14")]
            exact_content: Vec<u8>,
        }
        #[derive(Clone, PartialEq, Message)]
        struct LegacyResponse {
            #[prost(message, repeated, tag = "3")]
            chunks: Vec<LegacyChunk>,
            #[prost(uint64, tag = "4")]
            total_source_bytes: u64,
        }
        let legacy = LegacyResponse {
            chunks: vec![LegacyChunk {
                content: String::new(),
                encoding: daemon::SourceReadEncoding::Bytes as i32,
                exact_content: b"abc".to_vec(),
            }],
            total_source_bytes: 3,
        };
        let response = daemon::SourceReadResponse {
            chunks: vec![daemon::FirstSliceSourceChunk {
                encoding: daemon::SourceReadEncoding::Bytes as i32,
                exact_content: b"abc".to_vec(),
                ..Default::default()
            }],
            total_source_bytes: 3,
            ..Default::default()
        };
        assert_eq!(response.encode_to_vec(), legacy.encode_to_vec());
        let text = daemon::SourceReadResponse {
            chunks: vec![daemon::FirstSliceSourceChunk {
                content: "abc".to_owned(),
                encoding: daemon::SourceReadEncoding::LosslessText as i32,
                physical_encoding: Some(daemon::SourcePhysicalEncoding::Utf16Le as i32),
                ..Default::default()
            }],
            total_source_bytes: 6,
            total_text_bytes: 3,
            ..Default::default()
        };
        let encoded = text.encode_to_vec();
        assert_eq!(
            daemon::SourceReadResponse::decode(encoded.as_slice()).unwrap(),
            text
        );
        let older = LegacyResponse::decode(encoded.as_slice()).unwrap();
        assert_eq!(older.total_source_bytes, 6);
        assert_eq!(older.chunks[0].content, "abc");
        assert_eq!(older.chunks[0].encoding, 2);
        assert!(older.chunks[0].exact_content.is_empty());
        assert_eq!(
            daemon::FirstSliceSourceChunk {
                physical_encoding: Some(daemon::SourcePhysicalEncoding::Utf8 as i32),
                ..Default::default()
            }
            .encode_to_vec(),
            [0x88, 0x01, 0x00]
        );
        assert_eq!(
            daemon::SourceReadResponse {
                total_text_bytes: 3,
                ..Default::default()
            }
            .encode_to_vec(),
            [0x40, 0x03]
        );
        assert_eq!(
            daemon::SourceReadRequest {
                encoding: daemon::SourceReadEncoding::LosslessText as i32,
                ..Default::default()
            }
            .encode_to_vec(),
            [0x48, 0x02]
        );
    }

    #[test]
    fn lossless_prefix_controls_are_presence_sensitive_and_exact_bytes_are_unchanged() {
        use generated::daemon::v1 as daemon;
        #[derive(Clone, PartialEq, Message)]
        struct ExactRequest {
            #[prost(enumeration = "daemon::SourceReadEncoding", tag = "9")]
            encoding: i32,
        }
        #[derive(Clone, PartialEq, Message)]
        struct ExactResponse {
            #[prost(uint64, tag = "8")]
            total_text_bytes: u64,
        }
        let exact = daemon::SourceReadRequest {
            encoding: daemon::SourceReadEncoding::LosslessText as i32,
            ..Default::default()
        };
        assert_eq!(
            exact.encode_to_vec(),
            ExactRequest {
                encoding: exact.encoding
            }
            .encode_to_vec()
        );
        let response = daemon::SourceReadResponse {
            total_text_bytes: 3,
            ..Default::default()
        };
        assert_eq!(
            response.encode_to_vec(),
            ExactResponse {
                total_text_bytes: 3
            }
            .encode_to_vec()
        );
        for cap in [0, 1, 512 * 1024] {
            let request = daemon::SourceReadRequest {
                maximum_text_bytes_per_chunk: Some(cap),
                ..exact.clone()
            };
            assert_ne!(request.encode_to_vec(), exact.encode_to_vec());
            assert_eq!(
                daemon::SourceReadRequest::decode(request.encode_to_vec().as_slice()).unwrap(),
                request
            );
            assert_eq!(
                ExactRequest::decode(request.encode_to_vec().as_slice())
                    .unwrap()
                    .encoding,
                exact.encoding
            );
        }
        assert_eq!(
            daemon::SourceReadRequest {
                maximum_text_bytes_per_chunk: Some(0),
                ..Default::default()
            }
            .encode_to_vec(),
            [0x50, 0x00]
        );
        for (clipped, byte) in [(false, 0), (true, 1)] {
            let prefix = daemon::SourceReadResponse {
                prefix_truncated: Some(clipped),
                ..Default::default()
            };
            assert_eq!(prefix.encode_to_vec(), [0x48, byte]);
            assert_eq!(
                daemon::SourceReadResponse::decode(prefix.encode_to_vec().as_slice()).unwrap(),
                prefix
            );
        }
        assert_eq!(LOSSLESS_SOURCE_TEXT_PROTOCOL_MINOR, 24);
        assert_eq!(LOSSLESS_SOURCE_TEXT_PREFIX_PROTOCOL_MINOR, 25);
    }

    #[test]
    fn source_metadata_quote_is_separate_and_uses_free_tag_fifty_two() {
        use generated::daemon::v1 as daemon;
        let request = daemon::RequestEnvelope {
            request: Some(
                daemon::request_envelope::Request::SourceTextPrefixMetadataQuote(
                    daemon::SourceTextPrefixMetadataQuoteRequest::default(),
                ),
            ),
            ..Default::default()
        };
        assert_eq!(request.encode_to_vec(), [0xa2, 0x03, 0x00]);
        assert_eq!(
            daemon::RequestEnvelope::decode(request.encode_to_vec().as_slice()).unwrap(),
            request
        );
        let response = daemon::ResponseEnvelope {
            response: Some(
                daemon::response_envelope::Response::SourceTextPrefixMetadataQuote(
                    daemon::SourceTextPrefixMetadataQuoteResponse::default(),
                ),
            ),
            ..Default::default()
        };
        assert_eq!(response.encode_to_vec(), [0xa2, 0x03, 0x00]);
        assert_eq!(
            daemon::ResponseEnvelope::decode(response.encode_to_vec().as_slice()).unwrap(),
            response
        );
        let upper = daemon::SourceTextPrefixFixedUpper {
            json_bytes: 1,
            memory_bytes: 2,
            rows: 3,
            traversal_facts: 4,
            paths: 5,
        };
        assert_eq!(upper.encode_to_vec(), [8, 1, 16, 2, 24, 3, 32, 4, 40, 5]);
        assert_eq!(SOURCE_TEXT_PREFIX_METADATA_QUOTE_PROTOCOL_MINOR, 26);
        assert_eq!(SOURCE_TEXT_PREFIX_METADATA_QUOTE_POLICY_VERSION, 1);
    }

    #[test]
    fn source_find_wire_tags_are_additive_and_round_trip() {
        use generated::daemon::v1 as daemon;

        let request = daemon::RequestEnvelope {
            request: Some(daemon::request_envelope::Request::SourceFind(
                daemon::SourceFindRequest::default(),
            )),
            ..Default::default()
        };
        let response = daemon::ResponseEnvelope {
            response: Some(daemon::response_envelope::Response::SourceFind(
                daemon::SourceFindResponse::default(),
            )),
            ..Default::default()
        };
        let wire = [0xaa, 0x03, 0x00];
        assert_eq!(request.encode_to_vec(), wire);
        assert_eq!(response.encode_to_vec(), wire);
        assert_eq!(
            daemon::RequestEnvelope::decode(wire.as_slice()).unwrap(),
            request
        );
        assert_eq!(
            daemon::ResponseEnvelope::decode(wire.as_slice()).unwrap(),
            response
        );
        assert_eq!(SOURCE_FIND_PROTOCOL_MINOR, 27);
        assert_eq!(daemon::SourceFindStop::EndOfSource as i32, 0);
        assert_eq!(daemon::SourceFindStop::ScanLimit as i32, 1);
        assert_eq!(daemon::SourceFindStop::MatchLimit as i32, 2);
        assert_eq!(daemon::SourceFindStop::MatcherMemoryLimit as i32, 3);
        assert_eq!(daemon::SourceFindStop::ResponseMemoryLimit as i32, 4);
        assert_eq!(daemon::SourceFindStop::ResultLimit as i32, 5);
    }

    #[test]
    fn clean_rebuild_wire_tags_are_additive_and_frozen() {
        use generated::daemon::v1 as daemon;

        assert_eq!(
            daemon::RepositoryIndexMode::RepositoryIndexRebuild as i32,
            4
        );
        assert_eq!(
            daemon::RepositoryBuildStrategy::RepositoryBuildCleanRebuild as i32,
            5
        );
        assert_eq!(
            daemon::RepositoryFactWorkCause::RepositoryFactWorkUserRequestedCleanRebuild as i32,
            7
        );
        assert_eq!(
            daemon::RepositoryIndexAnalysisMode::RepositoryIndexAnalysisStructural as i32,
            1
        );
        assert_eq!(
            daemon::RepositoryIndexAnalysisMode::RepositoryIndexAnalysisDeep as i32,
            2
        );
    }

    #[test]
    fn legacy_repository_index_decoder_ignores_selected_clean_rebuild_analysis_mode() {
        use generated::{common::v1 as common, daemon::v1 as daemon};

        #[derive(Clone, PartialEq, Message)]
        struct LegacyRepositoryIndexResponse {
            #[prost(message, optional, tag = "1")]
            schema_version: Option<common::ContractVersion>,
            #[prost(enumeration = "daemon::RepositoryIndexMode", tag = "14")]
            mode: i32,
            #[prost(message, optional, tag = "15")]
            semantic_operation: Option<common::OperationId>,
        }

        let current = daemon::RepositoryIndexResponse {
            schema_version: Some(common::ContractVersion { major: 1, minor: 0 }),
            mode: daemon::RepositoryIndexMode::RepositoryIndexRebuild as i32,
            selected_analysis_mode: daemon::RepositoryIndexAnalysisMode::RepositoryIndexAnalysisDeep
                as i32,
            ..Default::default()
        };
        let decoded = LegacyRepositoryIndexResponse::decode(current.encode_to_vec().as_slice())
            .expect("a protocol 1.15 decoder skips selected analysis mode");
        assert_eq!(
            decoded.mode,
            daemon::RepositoryIndexMode::RepositoryIndexRebuild as i32
        );

        let without_analysis_mode = daemon::RepositoryIndexResponse {
            selected_analysis_mode: daemon::RepositoryIndexAnalysisMode::Unspecified as i32,
            ..current
        };
        assert_eq!(
            decoded.encode_to_vec(),
            without_analysis_mode.encode_to_vec()
        );
    }

    #[test]
    fn legacy_operation_status_decoder_ignores_current_additive_fields() {
        use generated::{common::v1 as common, daemon::v1 as daemon};

        // This local shape freezes the fields known to protocol 1.8 so an
        // additive current response is exercised through an actual old decoder.
        #[derive(Clone, PartialEq, Message)]
        struct LegacyRepositoryOperationStatusResponse {
            #[prost(message, optional, tag = "1")]
            schema_version: Option<common::ContractVersion>,
            #[prost(message, optional, tag = "2")]
            operation: Option<daemon::OperationStatus>,
            #[prost(message, optional, tag = "3")]
            published_generation: Option<common::GenerationId>,
            #[prost(uint64, tag = "4")]
            started_unix_ms: u64,
            #[prost(uint64, tag = "5")]
            peak_rss_bytes: u64,
            #[prost(uint64, tag = "6")]
            written_bytes: u64,
            #[prost(uint64, tag = "7")]
            files_examined: u64,
            #[prost(uint32, optional, tag = "8")]
            retry_after_ms: Option<u32>,
        }

        let response = daemon::RepositoryOperationStatusResponse {
            schema_version: Some(common::ContractVersion { major: 1, minor: 0 }),
            operation: Some(daemon::OperationStatus {
                operation: Some(common::OperationId { value: vec![7; 20] }),
                state: daemon::OperationState::Succeeded as i32,
                revision: 9,
                completed_units: 4,
                total_units: 4,
                error: None,
                kind: daemon::OperationKind::RepositoryIndex as i32,
                stage: daemon::OperationStage::Cleanup as i32,
                plan_hash: vec![3; 32],
                detached: true,
                cancellation_requested: false,
                deadline_unix_ms: None,
                lease_expires_unix_ms: None,
                recovery_class: daemon::RecoveryClass::NotApplicable as i32,
            }),
            published_generation: Some(common::GenerationId {
                value: vec![11; 24],
            }),
            started_unix_ms: 1,
            peak_rss_bytes: 2,
            written_bytes: 3,
            files_examined: 4,
            retry_after_ms: None,
            bytes_examined: 5,
            index_stage: "complete".to_owned(),
            semantic_operation: Some(common::OperationId {
                value: vec![13; 20],
            }),
            build_strategy: daemon::RepositoryBuildStrategy::RepositoryBuildDependencyDirected
                as i32,
            fallback_reason: None,
            invalidated_units: 6,
            changed_inputs: 7,
            changed_files: 8,
            reused_files: 9,
            rebuilt_files: 10,
            reused_facts: 11,
            rebuilt_facts: 12,
            referenced_bytes: 13,
            newly_written_bytes: 14,
            reserved_memory_bytes: 15,
            owned_memory_bytes: 16,
            invalidation_trace_json: Some(br#"{"version":"1.0"}"#.to_vec()),
            retained_durable_bytes: 17,
            fact_work: None,
            planning: None,
            index_completion: Some(daemon::RepositoryIndexCompletion {
                repository: Some(common::RepositoryId {
                    value: vec![15; 16],
                }),
                discovered_inputs: 7,
                indexed_files: 8,
                extracted_files: 1,
                entities: 9,
                elapsed_micros: 10,
                diagnostics: Vec::new(),
            }),
        };

        let encoded = response.encode_to_vec();
        let current = daemon::RepositoryOperationStatusResponse::decode(encoded.as_slice())
            .expect("current repository operation status round trips");
        assert_eq!(current.index_completion, response.index_completion);
        let decoded = LegacyRepositoryOperationStatusResponse::decode(encoded.as_slice())
            .expect("a protocol 1.8 decoder skips additive fields");
        assert_eq!(decoded.schema_version, response.schema_version);
        assert_eq!(decoded.operation, response.operation);
        assert_eq!(decoded.published_generation, response.published_generation);
        assert_eq!(decoded.started_unix_ms, 1);
        assert_eq!(decoded.files_examined, 4);
    }

    #[test]
    fn generated_error_codes_match_the_normative_domain_registry() {
        use generated::common::v1;

        for definition in rootlight_error::ERROR_REGISTRY {
            let wire = v1::ErrorCode::try_from(definition.wire_number)
                .expect("registry wire number is generated");
            assert_eq!(wire.as_str_name(), definition.name);
        }
        assert!(v1::ErrorCode::try_from(23).is_err());
    }

    #[test]
    fn effective_budget_and_usage_extensions_round_trip() {
        use generated::daemon::v1;

        let envelope = v1::RequestEnvelope {
            request_id: 7,
            instance_nonce: vec![3; 16],
            timeout_ms: Some(1_000),
            effective_budget: Some(v1::FirstSliceEffectiveBudget {
                schema_version: FIRST_SLICE_EFFECTIVE_BUDGET_SCHEMA_VERSION,
                rows: 10,
                edges: 20,
                results: 3,
                source_bytes: 4_096,
                json_bytes: 8_192,
                estimated_tokens: 2_048,
                memory_bytes: 16_384,
                duration_micros: 500_000,
                depth: Some(4),
                paths: Some(5),
                source_verification_duration_explicit: None,
            }),
            request: Some(v1::request_envelope::Request::Health(v1::HealthRequest {})),
        };
        let encoded = envelope.encode_to_vec();
        let decoded =
            v1::RequestEnvelope::decode(encoded.as_slice()).expect("request envelope decodes");
        assert_eq!(decoded, envelope);

        for explicit in [None, Some(false), Some(true)] {
            let mut with_provenance = envelope.clone();
            with_provenance
                .effective_budget
                .as_mut()
                .expect("fixture has a complete budget")
                .source_verification_duration_explicit = explicit;
            let encoded = with_provenance.encode_to_vec();
            let decoded = v1::RequestEnvelope::decode(encoded.as_slice())
                .expect("source duration provenance decodes");
            assert_eq!(decoded, with_provenance);
        }

        let usage = v1::FirstSliceQueryUsage {
            rows: 1,
            edges: 2,
            results: 3,
            source_bytes: 4,
            json_bytes: 5,
            estimated_tokens: 6,
            elapsed_micros: 7,
            token_accounting: Some(
                v1::FirstSliceTokenAccountingProfile::FirstSliceTokenAccountingUtf8ByteUpperBoundV1
                    as i32,
            ),
            memory_bytes: Some(8),
        };
        let encoded = usage.encode_to_vec();
        let decoded =
            v1::FirstSliceQueryUsage::decode(encoded.as_slice()).expect("query usage decodes");
        assert_eq!(decoded, usage);
    }

    #[test]
    fn aggregate_source_recovery_is_additive_and_preserves_exact_cause_fields() {
        use generated::daemon::v1 as daemon;

        #[derive(Clone, PartialEq, Message)]
        struct LegacySource {
            #[prost(uint64, tag = "4")]
            total_source_bytes: u64,
        }
        let response = daemon::SourceReadResponse {
            total_source_bytes: 13,
            source_recovery: Some(daemon::SourceReadRecovery {
                cause: Some(daemon::AggregateSourceRecoveryCause {
                    source_inventory: Some(generated::common::v1::ContentHash {
                        value: vec![7; 32],
                    }),
                    members: 20,
                    derived_members: 3,
                    stage: daemon::AggregateSourceRecoveryStage::StructuralAppend as i32,
                    resource: daemon::AggregateSourceRecoveryResource::Occurrences as i32,
                    observed: 5000001,
                    limit: 5000000,
                    text_snapshot_bytes: 8192,
                }),
                files: vec![daemon::SourceRecoveryFile {
                    file: Some(generated::common::v1::FileId { value: vec![8; 20] }),
                    text_search: daemon::SourceRecoveryTextSearch::MetadataOnlyCaptured as i32,
                }],
            }),
            ..Default::default()
        };
        let encoded = response.encode_to_vec();
        assert_eq!(
            daemon::SourceReadResponse::decode(encoded.as_slice()).unwrap(),
            response
        );
        assert_eq!(
            LegacySource::decode(encoded.as_slice())
                .unwrap()
                .total_source_bytes,
            13
        );
        let absent = daemon::SourceReadResponse {
            total_source_bytes: 13,
            ..Default::default()
        };
        assert_eq!(
            absent.encode_to_vec(),
            LegacySource {
                total_source_bytes: 13
            }
            .encode_to_vec()
        );
    }
}

#[cfg(test)]
mod code_occurrences_tests;

#[cfg(test)]
mod source_editor_config_tests;
