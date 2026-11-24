//! Generates and verifies checked protobuf and JSON Schema artifacts.
//!
//! Generation happens in a temporary tree before update or comparison so a
//! failed compiler run cannot leave a partially updated public contract.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};

use crate::cargo_metadata::{MetadataCommand, MetadataError};
use prost::Message;
use prost_types::FileDescriptorSet;
use rootlight_catalog::{catalog_schema_compatibility, oracle_schema_compatibility};
use rootlight_config::{
    ConfigDocumentSchema, ConfigDocumentSchemaV1_1, ConfigDocumentSchemaV1_2,
    ConfigDocumentSchemaV1_3,
};
use rootlight_ir::{
    ExtensionSupport, IrDocument, IrDocumentSchema, IrLimits, LexicalEvidenceV1,
    NormalizedIrDocument, decode_extension_envelope, decode_ir_document, decode_legacy_ir_document,
    decode_lexical_evidence, decode_lexical_evidence_envelope,
};
use rootlight_mcp_contract::{
    CodeLocateInput, CodeLocateOutput, ErrorResponse, OperationStatusInput, RepoIndexInput,
    RepoIndexOutput, ResponseMetadata, SourceReadInput, SourceReadOutput, SymbolExplainInput,
    change::{
        ChangeImpactInput, ChangeImpactOutputV1_0, ChangeImpactOutputV1_1, ChangeImpactOutputV1_2,
        HistoryCompareInput, HistoryCompareInputV1_0, HistoryCompareOutputV1_0,
        HistoryCompareOutputV1_1, HistoryCompareOutputV1_2, PlanChangeInput, PlanChangeInputV1_0,
        PlanChangeOutputV1_0, PlanChangeOutputV1_1, TestsSelectInput, TestsSelectOutputV1_1,
    },
    context::{
        ContextPackInput, ContextPackOutputV1_0, ContextPackOutputV1_1, QueryAdvancedInput,
        QueryAdvancedOutput, QueryBatchInput, QueryBatchOutput,
    },
    intent::{
        ArchitectureCyclesInput, ArchitectureCyclesOutputV1_1, ArchitectureOverviewInput,
        ArchitectureOverviewOutputV1_1, CodeDeadInput, CodeDeadOutputV1_1, FlowTraceInput,
        FlowTraceOutput, SymbolRelationshipsInput, SymbolRelationshipsOutputV1_1,
    },
    repository::{
        RepoListInput, RepoListOutput, RepoStatusInput, RepoStatusOutput, RepoStatusOutputV1_0,
        RepoStatusOutputV1_1,
    },
    source_entity::{
        ChangeImpactOutputV1_3, ChangeImpactOutputV1_4, CodeLocateOutputV1_1, CodeLocateOutputV1_2,
        CodeLocateOutputV1_3, HistoryCompareOutputV1_3, HistoryCompareOutputV1_4,
        QueryAdvancedOutputV1_1, QueryAdvancedOutputV1_2, QueryAdvancedOutputV1_3,
        SymbolExplainOutputV1_2, SymbolExplainOutputV1_3, SymbolExplainOutputV1_4,
    },
    vertical::SymbolExplainOutputV1_1,
};
use rootlight_protocol::CURRENT_PROTOCOL_MINOR;
use rootlight_protocol::generated::common::v1::ContractVersion as ProtocolContractVersion;
use rootlight_storage::GENERATION_CONTRACT_VERSION;
use schemars::{JsonSchema, generate::SchemaSettings};
use serde::{Deserialize, Serialize};

const MANIFEST_VERSION: &str = "1.0";
const PROTO_FILES: [&str; 4] = [
    "common.proto",
    "ui_graph_v1.proto",
    "daemon_v1.proto",
    "adapter_v1.proto",
];
const GENERATED_RUST_FILES: [&str; 4] = [
    "rootlight.common.v1.rs",
    "rootlight.ui.graph.v1.rs",
    "rootlight.daemon.v1.rs",
    "rootlight.adapter.v1.rs",
];
const SCHEMA_ROOT: &str = "schemas/generated";
const PROTOCOL_GENERATED_ROOT: &str = "crates/rootlight-protocol/src/generated";
const COMPATIBILITY_ROOT: &str = "tests/fixtures/compatibility";
const STORAGE_COMPATIBILITY_BASELINES: [&str; 9] = [
    "storage/1.0/schema-fingerprints.json",
    "storage/1.1/schema-fingerprints.json",
    "storage/1.2/schema-fingerprints.json",
    "storage/1.2/oracle-4-schema-fingerprints.json",
    "storage/1.2/oracle-5-schema-fingerprints.json",
    "storage/1.2/oracle-6-schema-fingerprints.json",
    "storage/1.2/oracle-7-schema-fingerprints.json",
    "storage/1.2/oracle-8-schema-fingerprints.json",
    "storage/1.2/oracle-9-schema-fingerprints.json",
];
const STORAGE_GENERATOR_INPUTS: [&str; 2] = [
    "crates/rootlight-catalog/src/schema.rs",
    "crates/rootlight-storage/src/generation.rs",
];
const COMPATIBILITY_FILES: [&str; 4] = [
    "contract-0.1.json",
    "contract-0.2.json",
    "contract-1.0.json",
    "contract-2.0-rejected.json",
];
const LEXICAL_EXTENSION_BASELINE: &str = "extensions/rootlight.lexical/1/envelope.json";
const COMPATIBILITY_BASELINES: [&str; 15] = [
    LEXICAL_EXTENSION_BASELINE,
    "ir/1.0/document.json",
    "ir/1.1/document.json",
    "protobuf/1.0/contract-version.bin",
    "protobuf/1.0/contract-version.json",
    "protobuf/1.0/rootlight.desc",
    STORAGE_COMPATIBILITY_BASELINES[0],
    STORAGE_COMPATIBILITY_BASELINES[1],
    STORAGE_COMPATIBILITY_BASELINES[2],
    STORAGE_COMPATIBILITY_BASELINES[3],
    STORAGE_COMPATIBILITY_BASELINES[4],
    STORAGE_COMPATIBILITY_BASELINES[5],
    STORAGE_COMPATIBILITY_BASELINES[6],
    STORAGE_COMPATIBILITY_BASELINES[7],
    STORAGE_COMPATIBILITY_BASELINES[8],
];
const DAEMON_PROTOCOL_DESCRIPTOR_BASELINES: [(&str, &str); 27] = [
    ("1.1", "protobuf/1.1/rootlight.desc"),
    ("1.2", "protobuf/1.2/rootlight.desc"),
    ("1.3", "protobuf/1.3/rootlight.desc"),
    ("1.4", "protobuf/1.4/rootlight.desc"),
    ("1.5", "protobuf/1.5/rootlight.desc"),
    ("1.6", "protobuf/1.6/rootlight.desc"),
    ("1.7", "protobuf/1.7/rootlight.desc"),
    ("1.8", "protobuf/1.8/rootlight.desc"),
    ("1.9", "protobuf/1.9/rootlight.desc"),
    ("1.10", "protobuf/1.10/rootlight.desc"),
    ("1.11", "protobuf/1.11/rootlight.desc"),
    ("1.14", "protobuf/1.14/rootlight.desc"),
    ("1.15", "protobuf/1.15/rootlight.desc"),
    ("1.16", "protobuf/1.16/rootlight.desc"),
    ("1.17", "protobuf/1.17/rootlight.desc"),
    ("1.18", "protobuf/1.18/rootlight.desc"),
    ("1.19", "protobuf/1.19/rootlight.desc"),
    ("1.20", "protobuf/1.20/rootlight.desc"),
    ("1.21", "protobuf/1.21/rootlight.desc"),
    ("1.22", "protobuf/1.22/rootlight.desc"),
    ("1.23", "protobuf/1.23/rootlight.desc"),
    ("1.25", "protobuf/1.25/rootlight.desc"),
    ("1.26", "protobuf/1.26/rootlight.desc"),
    ("1.27", "protobuf/1.27/rootlight.desc"),
    ("1.30", "protobuf/1.30/rootlight.desc"),
    ("1.31", "protobuf/1.31/rootlight.desc"),
    ("1.32", "protobuf/1.32/rootlight.desc"),
];
const SCHEMA_PROVENANCE_INPUTS: [&str; 35] = [
    "Cargo.lock",
    "crates/rootlight-config/src/lib.rs",
    "crates/rootlight-error/src/lib.rs",
    "crates/rootlight-ids/src/lib.rs",
    "crates/rootlight-ir/src/lexical.rs",
    "crates/rootlight-ir/src/source_projection.rs",
    "crates/rootlight-ir/src/lib.rs",
    "crates/rootlight-ir/src/aggregate_source_recovery.rs",
    "crates/rootlight-ir/src/normalized.rs",
    "crates/rootlight-ir/src/validation.rs",
    "crates/rootlight-mcp-contract/src/lib.rs",
    "crates/rootlight-mcp-contract/src/conditional_activity.rs",
    "crates/rootlight-mcp-contract/src/change.rs",
    "crates/rootlight-mcp-contract/src/code_occurrences.rs",
    "crates/rootlight-mcp-contract/src/context.rs",
    "crates/rootlight-mcp-contract/src/intent.rs",
    "crates/rootlight-mcp-contract/src/repository.rs",
    "crates/rootlight-mcp-contract/src/source_entity.rs",
    "crates/rootlight-mcp-contract/src/source_text.rs",
    "crates/rootlight-mcp-contract/src/source_recovery.rs",
    "crates/rootlight-mcp-contract/src/source_editorconfig.rs",
    "crates/rootlight-mcp-contract/src/source_find.rs",
    "crates/rootlight-mcp-contract/src/pagination.rs",
    "crates/rootlight-mcp-contract/src/vertical.rs",
    "tests/fixtures/mcp/1.0/schemas/mcp-repo-list-input-1.0.schema.json",
    "tests/fixtures/mcp/1.0/schemas/mcp-repo-list-output-1.0.schema.json",
    "tests/fixtures/mcp/1.0/tool-contracts.json",
    "tests/fixtures/mcp/1.0/tool-transcript.jsonl",
    "tests/fixtures/mcp/2.0/repo-list-contract.json",
    "schemas/generated/json/mcp-source-find-input-1.0.schema.json",
    "schemas/generated/json/mcp-source-find-output-1.0.schema.json",
    "xtask/Cargo.toml",
    "xtask/src/cargo_metadata.rs",
    "xtask/src/main.rs",
    "xtask/src/schemas.rs",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GenerateMode {
    Update,
    Check,
}

pub(crate) fn generate(mode: GenerateMode) -> Result<(), SchemaError> {
    let workspace_root = workspace_root()?;
    let temporary = tempfile::tempdir().map_err(SchemaError::CreateTemporaryDirectory)?;
    let staged_root = temporary.path();

    generate_protobuf(&workspace_root, staged_root)?;
    generate_json_schemas(&workspace_root, staged_root)?;
    validate_generated_json_schemas(&workspace_root, staged_root)?;
    generate_manifest(&workspace_root, staged_root)?;

    match mode {
        GenerateMode::Update => update_outputs(&workspace_root, staged_root)?,
        GenerateMode::Check => check_outputs(&workspace_root, staged_root)?,
    }

    let action = match mode {
        GenerateMode::Update => "updated",
        GenerateMode::Check => "verified",
    };
    println!("schema artifacts {action}");
    Ok(())
}

/// Freezes the checked-in current daemon descriptor before an additive minor bump.
///
/// # Errors
///
/// Returns [`SchemaError`] when the current generated descriptor is missing or
/// the target baseline already exists.
pub(crate) fn freeze_daemon_protocol() -> Result<(), SchemaError> {
    let workspace_root = workspace_root()?;
    let source = workspace_root
        .join(SCHEMA_ROOT)
        .join("protobuf/rootlight.desc");
    let destination = workspace_root.join(COMPATIBILITY_ROOT).join(format!(
        "protobuf/1.{CURRENT_PROTOCOL_MINOR}/rootlight.desc"
    ));
    if destination.exists() {
        return Err(SchemaError::ProtocolBaselineAlreadyExists(destination));
    }
    write_bytes(&destination, &read_bytes(&source)?)?;
    println!("daemon protocol 1.{CURRENT_PROTOCOL_MINOR} descriptor frozen");
    Ok(())
}

pub(crate) fn check_compatibility() -> Result<(), SchemaError> {
    let workspace_root = workspace_root()?;
    let fixtures = load_compatibility_fixtures(&workspace_root)?;
    if fixtures
        .iter()
        .any(|fixture| fixture.fixture_version != MANIFEST_VERSION)
    {
        return Err(SchemaError::UnsupportedCompatibilityFixtureVersion);
    }
    let observed_versions: Vec<String> = fixtures
        .iter()
        .map(|fixture| fixture.contract_version.clone())
        .collect();
    if observed_versions != ["0.1", "0.2", "1.0", "2.0"] {
        return Err(SchemaError::CompatibilityFixtureSet(observed_versions));
    }

    for fixture in fixtures {
        match fixture.disposition {
            FixtureDisposition::DraftLegacy | FixtureDisposition::Production => {
                if fixture.disposition == FixtureDisposition::Production
                    && fixture.contract_version != MANIFEST_VERSION
                {
                    return Err(SchemaError::CompatibilityDispositionMismatch {
                        version: fixture.contract_version,
                    });
                }
                let configuration = fixture.configuration.as_ref().ok_or_else(|| {
                    SchemaError::CompatibilityMissingConfiguration {
                        version: fixture.contract_version.clone(),
                    }
                })?;
                let version = configuration
                    .get("version")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| SchemaError::CompatibilityMissingConfiguration {
                        version: fixture.contract_version.clone(),
                    })?;
                let parsed = rootlight_config::ContractVersion::parse(version).map_err(|_| {
                    SchemaError::CompatibilityConfigurationRejected {
                        version: fixture.contract_version.clone(),
                    }
                })?;
                parsed.require_supported().map_err(|_| {
                    SchemaError::CompatibilityConfigurationRejected {
                        version: fixture.contract_version.clone(),
                    }
                })?;
                validate_configuration_schema(
                    &workspace_root,
                    &fixture.contract_version,
                    configuration,
                    true,
                )?;
                validate_configuration_semantics(&fixture.contract_version, configuration)?;
                let metadata = fixture.mcp_response_metadata.as_ref().ok_or_else(|| {
                    SchemaError::CompatibilityMissingMcpMetadata {
                        version: fixture.contract_version.clone(),
                    }
                })?;
                serde_json::from_value::<ResponseMetadata>(metadata.clone()).map_err(|source| {
                    SchemaError::CompatibilityMcpRejected {
                        version: fixture.contract_version.clone(),
                        source,
                    }
                })?;
                if fixture.disposition == FixtureDisposition::Production {
                    validate_production_baselines(&workspace_root, &fixture)?;
                }
            }
            FixtureDisposition::UnsupportedMajor => {
                let configuration = fixture.configuration.as_ref().ok_or_else(|| {
                    SchemaError::CompatibilityMissingConfiguration {
                        version: fixture.contract_version.clone(),
                    }
                })?;
                let version = configuration
                    .get("version")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| SchemaError::CompatibilityMissingConfiguration {
                        version: fixture.contract_version.clone(),
                    })?;
                validate_configuration_schema(
                    &workspace_root,
                    &fixture.contract_version,
                    configuration,
                    false,
                )?;
                let parsed = rootlight_config::ContractVersion::parse(version)
                    .map_err(|_| SchemaError::CompatibilityExpectedMajorRejection)?;
                if parsed.require_supported().is_ok() {
                    return Err(SchemaError::CompatibilityExpectedMajorRejection);
                }
                let ir = fixture
                    .ir
                    .ok_or(SchemaError::CompatibilityMissingIrDocument {
                        version: fixture.contract_version.clone(),
                    })?;
                validate_ir_document(&workspace_root, &fixture.contract_version, &ir, false)?;
            }
        }
    }

    validate_daemon_protocol_baselines(&workspace_root)?;
    validate_protobuf_unknown_field_skip()?;
    validate_storage_compatibility(&workspace_root)?;
    println!("compatibility: frozen configuration 1.0 and 1.1 fixtures verified");
    println!("compatibility: frozen protobuf descriptor is a compatible subset");
    println!(
        "compatibility: {} frozen daemon protocol descriptors verified",
        DAEMON_PROTOCOL_DESCRIPTOR_BASELINES.len()
    );
    println!("compatibility: frozen protobuf wire semantics verified");
    println!("compatibility: frozen IR 1.0 and normalized IR 1.1 documents verified");
    println!("compatibility: frozen rootlight.lexical extension version 1 verified");
    println!("compatibility: unsupported IR major and minor versions rejected");
    println!("compatibility: generation and SQLite schema fingerprints verified");
    Ok(())
}

fn validate_storage_compatibility(workspace_root: &Path) -> Result<(), SchemaError> {
    let fixtures = STORAGE_COMPATIBILITY_BASELINES
        .iter()
        .map(|relative| {
            let path = workspace_root.join(COMPATIBILITY_ROOT).join(relative);
            serde_json::from_slice::<StorageCompatibilityFixture>(&read_bytes(&path)?)
                .map_err(|source| SchemaError::ParseCompatibilityFixture { path, source })
        })
        .collect::<Result<Vec<_>, _>>()?;
    if fixtures
        .iter()
        .any(|fixture| fixture.fixture_version != MANIFEST_VERSION)
        || fixtures
            .iter()
            .map(|fixture| {
                (
                    fixture.generation_contract.major,
                    fixture.generation_contract.minor,
                )
            })
            .collect::<Vec<_>>()
            != [
                (1, 0),
                (1, 1),
                (1, 2),
                (1, 2),
                (1, 2),
                (1, 2),
                (1, 2),
                (1, 2),
                (1, 2),
            ]
        || !schema_history_is_valid(&fixtures, |fixture| &fixture.catalog)
        || !schema_history_is_valid(&fixtures, |fixture| &fixture.oracle)
    {
        return Err(SchemaError::StorageCompatibilityMismatch);
    }
    let catalog = catalog_schema_compatibility();
    let oracle = oracle_schema_compatibility();
    let expected = StorageCompatibilityFixture {
        fixture_version: MANIFEST_VERSION.to_owned(),
        generation_contract: VersionFixture {
            major: GENERATION_CONTRACT_VERSION.major(),
            minor: GENERATION_CONTRACT_VERSION.minor(),
        },
        catalog: SqliteSchemaFixture {
            application_id: catalog.application_id(),
            schema_version: catalog.schema_version(),
            checksum: catalog.checksum().to_string(),
        },
        oracle: SqliteSchemaFixture {
            application_id: oracle.application_id(),
            schema_version: oracle.schema_version(),
            checksum: oracle.checksum().to_string(),
        },
    };
    if fixtures.last() != Some(&expected) {
        return Err(SchemaError::StorageCompatibilityMismatch);
    }
    Ok(())
}

fn schema_history_is_valid<'fixture>(
    fixtures: &'fixture [StorageCompatibilityFixture],
    select: impl Fn(&'fixture StorageCompatibilityFixture) -> &'fixture SqliteSchemaFixture,
) -> bool {
    fixtures.windows(2).all(|pair| {
        let previous = select(&pair[0]);
        let current = select(&pair[1]);
        previous.application_id == current.application_id
            && if previous.checksum == current.checksum {
                previous.schema_version == current.schema_version
            } else {
                previous.schema_version < current.schema_version
            }
    })
}

fn validate_configuration_schema(
    workspace_root: &Path,
    fixture_version: &str,
    configuration: &serde_json::Value,
    expected_valid: bool,
) -> Result<(), SchemaError> {
    let schema_name = configuration
        .get("version")
        .and_then(serde_json::Value::as_str)
        .and_then(|version| rootlight_config::ContractVersion::parse(version).ok())
        .map_or("config-1.3.schema.json", |version| {
            if version.major() == 1 {
                match version.minor() {
                    0 => "config-1.0.schema.json",
                    1 => "config-1.1.schema.json",
                    2 => "config-1.2.schema.json",
                    _ => "config-1.3.schema.json",
                }
            } else {
                "config-1.3.schema.json"
            }
        });
    let path = workspace_root
        .join(SCHEMA_ROOT)
        .join("json")
        .join(schema_name);
    let schema: serde_json::Value = serde_json::from_slice(&read_bytes(&path)?)
        .map_err(|source| SchemaError::ParseGeneratedJson { path, source })?;
    let validator = jsonschema::draft202012::new(&schema).map_err(|source| {
        SchemaError::CompileGeneratedSchema {
            name: schema_name.to_owned(),
            detail: source.to_string(),
        }
    })?;
    if validator.is_valid(configuration) != expected_valid {
        return Err(SchemaError::CompatibilityConfigurationSchema {
            version: fixture_version.to_owned(),
            expected_valid,
        });
    }
    Ok(())
}

fn validate_configuration_semantics(
    fixture_version: &str,
    configuration: &serde_json::Value,
) -> Result<(), SchemaError> {
    let version = configuration
        .get("version")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| SchemaError::CompatibilityMissingConfiguration {
            version: fixture_version.to_owned(),
        })?;
    if configuration
        .get("extensions")
        .and_then(serde_json::Value::as_object)
        .is_some_and(|extensions| !extensions.is_empty())
    {
        return Err(SchemaError::CompatibilityExtensionFixtureUnsupported {
            version: fixture_version.to_owned(),
        });
    }

    let mut toml = format!("version = {version:?}\n");
    for section in ["security", "resources", "analysis", "storage"] {
        let Some(fields) = configuration
            .get(section)
            .and_then(serde_json::Value::as_object)
        else {
            continue;
        };
        toml.push_str(&format!("\n[{section}]\n"));
        for (key, value) in fields {
            let value = toml_scalar(value).ok_or_else(|| {
                SchemaError::CompatibilityConfigurationRejected {
                    version: fixture_version.to_owned(),
                }
            })?;
            toml.push_str(&format!("{key} = {value}\n"));
        }
    }

    rootlight_config::ConfigSnapshot::resolve(&[rootlight_config::ConfigLayer {
        source: rootlight_config::ConfigSource::User,
        contents: &toml,
    }])
    .map_err(|_| SchemaError::CompatibilityConfigurationRejected {
        version: fixture_version.to_owned(),
    })?;
    Ok(())
}

fn toml_scalar(value: &serde_json::Value) -> Option<String> {
    match value {
        serde_json::Value::String(value) => serde_json::to_string(value).ok(),
        serde_json::Value::Bool(value) => Some(value.to_string()),
        serde_json::Value::Number(value) => Some(value.to_string()),
        serde_json::Value::Null | serde_json::Value::Array(_) | serde_json::Value::Object(_) => {
            None
        }
    }
}

fn validate_production_baselines(
    workspace_root: &Path,
    fixture: &CompatibilityFixture,
) -> Result<(), SchemaError> {
    let ir_path = fixture.ir_document.as_deref().ok_or_else(|| {
        SchemaError::CompatibilityMissingIrDocument {
            version: fixture.contract_version.clone(),
        }
    })?;
    let ir = read_json_value(&workspace_root.join(COMPATIBILITY_ROOT).join(ir_path))?;
    validate_ir_document(workspace_root, &fixture.contract_version, &ir, true)?;
    validate_normalized_ir_baseline(workspace_root)?;
    validate_lexical_extension_baseline(workspace_root)?;

    let protobuf =
        fixture
            .protobuf
            .as_ref()
            .ok_or_else(|| SchemaError::CompatibilityMissingProtobuf {
                version: fixture.contract_version.clone(),
            })?;
    validate_descriptor_baseline(workspace_root, &protobuf.descriptor)?;
    validate_wire_baseline(workspace_root, &protobuf.wire_fixture)
}

fn validate_ir_document(
    workspace_root: &Path,
    fixture_version: &str,
    document: &serde_json::Value,
    expected_valid: bool,
) -> Result<(), SchemaError> {
    let path = workspace_root
        .join(SCHEMA_ROOT)
        .join("json/ir-1.0.schema.json");
    let schema: serde_json::Value = serde_json::from_slice(&read_bytes(&path)?)
        .map_err(|source| SchemaError::ParseGeneratedJson { path, source })?;
    let validator = jsonschema::draft202012::new(&schema).map_err(|source| {
        SchemaError::CompileGeneratedSchema {
            name: "ir-1.0.schema.json".to_owned(),
            detail: source.to_string(),
        }
    })?;
    let schema_valid = validator.is_valid(document);
    let encoded = serde_json::to_vec(document).map_err(SchemaError::SerializeJson)?;
    let decode_valid = decode_legacy_ir_document(&encoded, &IrLimits::default()).is_ok();
    if schema_valid != expected_valid || decode_valid != expected_valid {
        return Err(SchemaError::CompatibilityIrValidity {
            version: fixture_version.to_owned(),
            expected_valid,
            schema_valid,
            decode_valid,
        });
    }
    Ok(())
}

fn validate_normalized_ir_baseline(workspace_root: &Path) -> Result<(), SchemaError> {
    let document_path = workspace_root
        .join(COMPATIBILITY_ROOT)
        .join("ir/1.1/document.json");
    let document_bytes = read_bytes(&document_path)?;
    let document: serde_json::Value =
        serde_json::from_slice(&document_bytes).map_err(|source| {
            SchemaError::ParseCompatibilityFixture {
                path: document_path,
                source,
            }
        })?;
    let schema_path = workspace_root
        .join(SCHEMA_ROOT)
        .join("json/ir-1.1.schema.json");
    let schema: serde_json::Value =
        serde_json::from_slice(&read_bytes(&schema_path)?).map_err(|source| {
            SchemaError::ParseGeneratedJson {
                path: schema_path,
                source,
            }
        })?;
    let validator = jsonschema::draft202012::new(&schema).map_err(|source| {
        SchemaError::CompileGeneratedSchema {
            name: "ir-1.1.schema.json".to_owned(),
            detail: source.to_string(),
        }
    })?;
    let schema_valid = validator.is_valid(&document);
    let decode_valid = matches!(
        decode_ir_document(
            &document_bytes,
            &IrLimits::default(),
            &ExtensionSupport::default()
        ),
        Ok(IrDocument::NormalizedV1_1(_))
    );
    if !schema_valid || !decode_valid {
        return Err(SchemaError::CompatibilityIrValidity {
            version: "1.1".to_owned(),
            expected_valid: true,
            schema_valid,
            decode_valid,
        });
    }
    Ok(())
}

fn validate_lexical_extension_baseline(workspace_root: &Path) -> Result<(), SchemaError> {
    let fixture_path = workspace_root
        .join(COMPATIBILITY_ROOT)
        .join(LEXICAL_EXTENSION_BASELINE);
    let envelope_bytes = read_bytes(&fixture_path)?;
    let envelope = decode_extension_envelope(&envelope_bytes, &IrLimits::default())
        .map_err(|_| SchemaError::CompatibilityLexicalExtensionFixture)?;
    let payload: serde_json::Value = serde_json::from_str(&envelope.payload).map_err(|source| {
        SchemaError::ParseCompatibilityFixture {
            path: workspace_root
                .join(COMPATIBILITY_ROOT)
                .join(LEXICAL_EXTENSION_BASELINE),
            source,
        }
    })?;
    let schema_path = workspace_root
        .join(SCHEMA_ROOT)
        .join("json/ir-extension-rootlight-lexical-1.schema.json");
    let schema: serde_json::Value =
        serde_json::from_slice(&read_bytes(&schema_path)?).map_err(|source| {
            SchemaError::ParseGeneratedJson {
                path: schema_path,
                source,
            }
        })?;
    let validator = jsonschema::draft202012::new(&schema).map_err(|source| {
        SchemaError::CompileGeneratedSchema {
            name: "ir-extension-rootlight-lexical-1.schema.json".to_owned(),
            detail: source.to_string(),
        }
    })?;
    let schema_valid = validator.is_valid(&payload);
    let decode_valid = decode_lexical_evidence_envelope(&envelope).is_ok();
    if !schema_valid || !decode_valid {
        return Err(SchemaError::CompatibilityLexicalExtensionValidity {
            schema_valid,
            decode_valid,
        });
    }
    Ok(())
}

fn validate_descriptor_baseline(
    workspace_root: &Path,
    descriptor_relative: &str,
) -> Result<(), SchemaError> {
    let historical_path = workspace_root
        .join(COMPATIBILITY_ROOT)
        .join(descriptor_relative);
    let current_path = workspace_root
        .join(SCHEMA_ROOT)
        .join("protobuf/rootlight.desc");
    let historical = FileDescriptorSet::decode(read_bytes(&historical_path)?.as_slice())
        .map_err(SchemaError::CompatibilityDescriptorDecode)?;
    let current = FileDescriptorSet::decode(read_bytes(&current_path)?.as_slice())
        .map_err(SchemaError::CompatibilityDescriptorDecode)?;
    crate::protobuf_compatibility::require_compatible(&historical, &current)
        .map_err(SchemaError::CompatibilityDescriptor)
}

fn validate_daemon_protocol_baselines(workspace_root: &Path) -> Result<(), SchemaError> {
    let current_path = workspace_root
        .join(SCHEMA_ROOT)
        .join("protobuf/rootlight.desc");
    let current_bytes = read_bytes(&current_path)?;
    let current = FileDescriptorSet::decode(current_bytes.as_slice())
        .map_err(SchemaError::CompatibilityDescriptorDecode)?;

    for (_, descriptor_relative) in DAEMON_PROTOCOL_DESCRIPTOR_BASELINES {
        let historical_path = workspace_root
            .join(COMPATIBILITY_ROOT)
            .join(descriptor_relative);
        let historical_bytes = read_bytes(&historical_path)?;
        let historical = FileDescriptorSet::decode(historical_bytes.as_slice())
            .map_err(SchemaError::CompatibilityDescriptorDecode)?;
        crate::protobuf_compatibility::require_compatible(&historical, &current)
            .map_err(SchemaError::CompatibilityDescriptor)?;
    }
    Ok(())
}

fn validate_wire_baseline(
    workspace_root: &Path,
    fixture_relative: &str,
) -> Result<(), SchemaError> {
    let fixture_path = workspace_root
        .join(COMPATIBILITY_ROOT)
        .join(fixture_relative);
    let fixture: ProtobufWireFixture = serde_json::from_value(read_json_value(&fixture_path)?)
        .map_err(|source| SchemaError::ParseCompatibilityFixture {
            path: fixture_path.clone(),
            source,
        })?;
    if fixture.fixture_version != MANIFEST_VERSION
        || fixture.message != "rootlight.common.v1.ContractVersion"
    {
        return Err(SchemaError::CompatibilityProtobufFixture);
    }
    let wire_relative = Path::new(fixture_relative).with_file_name("contract-version.bin");
    let wire_path = workspace_root.join(COMPATIBILITY_ROOT).join(wire_relative);
    let wire = read_bytes(&wire_path)?;
    if hex(&wire) != fixture.wire_hex || blake3::hash(&wire).to_hex().as_str() != fixture.blake3 {
        return Err(SchemaError::CompatibilityProtobufFixture);
    }
    let decoded = ProtocolContractVersion::decode(wire.as_slice())
        .map_err(SchemaError::CompatibilityProtobufDecode)?;
    if decoded.major != fixture.expected.major || decoded.minor != fixture.expected.minor {
        return Err(SchemaError::CompatibilityProtobufSemantics);
    }
    Ok(())
}

fn read_json_value(path: &Path) -> Result<serde_json::Value, SchemaError> {
    serde_json::from_slice(&read_bytes(path)?).map_err(|source| {
        SchemaError::ParseCompatibilityFixture {
            path: path.to_path_buf(),
            source,
        }
    })
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(char::from(DIGITS[usize::from(byte >> 4)]));
        output.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    output
}

fn validate_protobuf_unknown_field_skip() -> Result<(), SchemaError> {
    let mut encoded = ProtocolContractVersion { major: 1, minor: 0 }.encode_to_vec();
    encoded.extend_from_slice(&[0x98, 0x06, 0x07]);
    let decoded = ProtocolContractVersion::decode(encoded.as_slice())
        .map_err(SchemaError::CompatibilityProtobufDecode)?;
    if decoded.major != 1 || decoded.minor != 0 {
        return Err(SchemaError::CompatibilityProtobufSemantics);
    }
    Ok(())
}

fn workspace_root() -> Result<PathBuf, SchemaError> {
    MetadataCommand::new()
        .no_deps()
        .exec()
        .map(|metadata| metadata.workspace_root)
        .map_err(SchemaError::Metadata)
}

fn load_compatibility_fixtures(
    workspace_root: &Path,
) -> Result<Vec<CompatibilityFixture>, SchemaError> {
    COMPATIBILITY_FILES
        .iter()
        .map(|name| {
            let path = workspace_root.join(COMPATIBILITY_ROOT).join(name);
            let bytes = read_bytes(&path)?;
            serde_json::from_slice(&bytes)
                .map_err(|source| SchemaError::ParseCompatibilityFixture { path, source })
        })
        .collect()
}

fn generate_protobuf(workspace_root: &Path, staged_root: &Path) -> Result<(), SchemaError> {
    let proto_root = workspace_root.join("proto");
    let output_root = staged_root.join(PROTOCOL_GENERATED_ROOT);
    let descriptor_path = staged_root
        .join(SCHEMA_ROOT)
        .join("protobuf/rootlight.desc");
    create_parent(&descriptor_path)?;
    fs::create_dir_all(&output_root).map_err(|source| SchemaError::Write {
        path: output_root.clone(),
        source,
    })?;

    let protoc = protoc_bin_vendored::protoc_bin_path().map_err(SchemaError::VendoredProtoc)?;
    let include = protoc_bin_vendored::include_path().map_err(SchemaError::VendoredProtoc)?;
    let inputs: Vec<PathBuf> = PROTO_FILES
        .iter()
        .map(|name| proto_root.join(name))
        .collect();

    let mut config = prost_build::Config::new();
    config
        .protoc_executable(protoc)
        .out_dir(&output_root)
        .file_descriptor_set_path(&descriptor_path)
        .btree_map([".rootlight.common.v1.PublicError.details"])
        .boxed(".rootlight.daemon.v1.SourceEditorConfigDerivation.kind.indent_size_from_tab_width")
        .boxed(".rootlight.daemon.v1.SourceEditorConfigResponse.outcome.effective")
        .field_attribute(".", "#[allow(missing_docs)]")
        .enum_attribute(".", "#[allow(missing_docs)]");
    config
        .compile_protos(&inputs, &[proto_root, include])
        .map_err(SchemaError::CompileProtobuf)?;
    rewrite_legacy_lease_rustdoc(&output_root)?;

    let module = r#"// @generated by `cargo xtask generate`; do not edit.
//! Generated protobuf modules checked in for offline builds.

/// Common version, identity, error, and extension messages.
pub mod common {
    /// Version 1 common messages.
    pub mod v1 {
        include!("rootlight.common.v1.rs");
    }
}

/// Daemon protocol negotiation messages.
pub mod daemon {
    /// Version 1 daemon negotiation messages.
    pub mod v1 {
        include!("rootlight.daemon.v1.rs");
    }
}

/// Source-free compact graph page messages.
pub mod ui {
    /// UI graph messages.
    pub mod graph {
        /// Version 1 UI graph messages.
        pub mod v1 {
            include!("rootlight.ui.graph.v1.rs");
        }
    }
}

/// Isolated adapter capability messages.
pub mod adapter {
    /// Version 1 adapter capability messages.
    pub mod v1 {
        include!("rootlight.adapter.v1.rs");
    }
}
"#;
    write_bytes(&output_root.join("mod.rs"), module.as_bytes())
}

fn rewrite_legacy_lease_rustdoc(output_root: &Path) -> Result<(), SchemaError> {
    let path = output_root.join("rootlight.daemon.v1.rs");
    let bytes = read_bytes(&path)?;
    let source = String::from_utf8(bytes).map_err(|source| SchemaError::GeneratedRustUtf8 {
        path: path.clone(),
        source,
    })?;
    let replacements = [
        (
            "/// Extends one attached operation lease for its authenticated owner.",
            "/// Legacy compatibility request. P1 lease renewal is unsupported, and current\n\
             /// peers never negotiate or execute this operation.",
        ),
        (
            "/// Returns the durable operation after lease renewal.",
            "/// Legacy compatibility response retained for wire decoding. Current services\n\
             /// never produce this response.",
        ),
    ];
    let mut rewritten = source;
    for (expected, replacement) in replacements {
        if !rewritten.contains(expected) {
            return Err(SchemaError::GeneratedRustdocTemplate(expected));
        }
        rewritten = rewritten.replacen(expected, replacement, 1);
    }
    write_bytes(&path, rewritten.as_bytes())
}

fn generate_json_schemas(workspace_root: &Path, staged_root: &Path) -> Result<(), SchemaError> {
    let schema_root = staged_root.join(SCHEMA_ROOT).join("json");
    for name in [
        "mcp-repo-list-input-1.0.schema.json",
        "mcp-repo-list-output-1.0.schema.json",
    ] {
        let fixture = workspace_root
            .join("tests/fixtures/mcp/1.0/schemas")
            .join(name);
        write_bytes(&schema_root.join(name), &read_bytes(&fixture)?)?;
    }
    for name in [
        "mcp-source-find-input-1.0.schema.json",
        "mcp-source-find-output-1.0.schema.json",
        "mcp-architecture-overview-input-1.0.schema.json",
        "mcp-architecture-overview-output-1.0.schema.json",
        "mcp-architecture-cycles-input-1.0.schema.json",
        "mcp-architecture-cycles-output-1.0.schema.json",
        "mcp-code-dead-input-1.0.schema.json",
        "mcp-code-dead-output-1.0.schema.json",
        "ir-1.1.schema.json",
        "ir-1.2.schema.json",
        "ir-1.3.schema.json",
        "ir-1.4.schema.json",
        "ir-1.5.schema.json",
        "ir-1.6.schema.json",
        "mcp-symbol-explain-input-1.0.schema.json",
        "mcp-symbol-explain-output-1.0.schema.json",
        "mcp-symbol-relationships-input-1.0.schema.json",
        "mcp-symbol-relationships-output-1.0.schema.json",
        "mcp-tests-select-input-1.0.schema.json",
        "mcp-tests-select-output-1.0.schema.json",
        "mcp-repo-index-input-1.0.schema.json",
        "mcp-repo-index-output-1.0.schema.json",
        "mcp-repo-index-input-1.1.schema.json",
        "mcp-repo-index-output-1.1.schema.json",
        "mcp-repo-index-input-1.2.schema.json",
        "mcp-repo-index-output-1.2.schema.json",
        "mcp-operation-status-input-1.0.schema.json",
        "mcp-operation-status-output-1.0.schema.json",
        "mcp-operation-status-input-1.1.schema.json",
        "mcp-operation-status-output-1.1.schema.json",
        "mcp-operation-status-input-1.2.schema.json",
        "mcp-operation-status-output-1.2.schema.json",
        "mcp-operation-status-input-1.3.schema.json",
        "mcp-operation-status-output-1.3.schema.json",
        "mcp-operation-status-input-1.4.schema.json",
        "mcp-operation-status-output-1.4.schema.json",
        "mcp-operation-status-input-1.5.schema.json",
        "mcp-operation-status-output-1.5.schema.json",
    ] {
        let retained = workspace_root.join(SCHEMA_ROOT).join("json").join(name);
        write_bytes(&schema_root.join(name), &read_bytes(&retained)?)?;
    }
    write_schema::<ConfigDocumentSchema>(&schema_root.join("config-1.0.schema.json"))?;
    write_schema::<ConfigDocumentSchemaV1_1>(&schema_root.join("config-1.1.schema.json"))?;
    write_schema::<ConfigDocumentSchemaV1_2>(&schema_root.join("config-1.2.schema.json"))?;
    write_schema::<ConfigDocumentSchemaV1_3>(&schema_root.join("config-1.3.schema.json"))?;
    write_schema::<IrDocumentSchema>(&schema_root.join("ir-1.0.schema.json"))?;
    write_normalized_ir_schema(&schema_root.join("ir-1.7.schema.json"))?;
    write_mcp_tool_schema_version::<CodeLocateInput>(&schema_root, "code.locate", "input", "1.9")?;
    write_mcp_tool_schema_version::<CodeLocateInput>(&schema_root, "code.locate", "input", "1.10")?;
    write_mcp_tool_schema_version::<rootlight_mcp_contract::source_entity::CodeLocateOutputV1_10>(
        &schema_root,
        "code.locate",
        "output",
        "1.10",
    )?;
    write_mcp_tool_schema_version::<rootlight_mcp_contract::source_entity::CodeLocateOutputV1_9>(
        &schema_root,
        "code.locate",
        "output",
        "1.9",
    )?;
    write_mcp_tool_schema_version::<SymbolExplainInput>(
        &schema_root,
        "symbol.explain",
        "input",
        "1.9",
    )?;
    write_mcp_tool_schema_version::<rootlight_mcp_contract::source_entity::SymbolExplainOutputV1_9>(
        &schema_root,
        "symbol.explain",
        "output",
        "1.9",
    )?;
    write_mcp_tool_schema_version::<QueryAdvancedInput>(
        &schema_root,
        "query.advanced",
        "input",
        "1.7",
    )?;
    write_mcp_tool_schema_version::<rootlight_mcp_contract::source_entity::QueryAdvancedOutputV1_7>(
        &schema_root,
        "query.advanced",
        "output",
        "1.7",
    )?;
    write_mcp_tool_schema_version::<ChangeImpactInput>(
        &schema_root,
        "change.impact",
        "input",
        "1.6",
    )?;
    write_mcp_tool_schema_version::<rootlight_mcp_contract::source_entity::ChangeImpactOutputV1_6>(
        &schema_root,
        "change.impact",
        "output",
        "1.6",
    )?;
    write_mcp_tool_schema_version::<HistoryCompareInput>(
        &schema_root,
        "history.compare",
        "input",
        "1.6",
    )?;
    write_mcp_tool_schema_version::<rootlight_mcp_contract::source_entity::HistoryCompareOutputV1_6>(
        &schema_root,
        "history.compare",
        "output",
        "1.6",
    )?;
    write_schema::<LexicalEvidenceV1>(
        &schema_root.join("ir-extension-rootlight-lexical-1.schema.json"),
    )?;
    write_schema::<rootlight_ir::LexicalProjectionSchema>(
        &schema_root.join("ir-extension-rootlight-lexical-2.schema.json"),
    )?;
    write_schema::<rootlight_ir::EncodedLexicalProjectionSchema>(
        &schema_root.join("ir-extension-rootlight-lexical-4.schema.json"),
    )?;
    write_schema::<ResponseMetadata>(&schema_root.join("mcp-response-metadata-1.0.schema.json"))?;
    write_schema::<ErrorResponse>(&schema_root.join("mcp-error-response-1.0.schema.json"))?;
    write_mcp_tool_schema_version::<RepoIndexInput>(&schema_root, "repo.index", "input", "1.3")?;
    write_mcp_tool_schema_version::<RepoIndexOutput>(&schema_root, "repo.index", "output", "1.3")?;
    write_mcp_tool_schema_version::<OperationStatusInput>(
        &schema_root,
        "operation.status",
        "input",
        "1.6",
    )?;
    write_mcp_tool_schema_version::<rootlight_mcp_contract::OperationStatusOutput>(
        &schema_root,
        "operation.status",
        "output",
        "1.6",
    )?;
    write_mcp_tool_schema_version::<CodeLocateInput>(&schema_root, "code.locate", "input", "1.4")?;
    write_mcp_tool_schema_version::<rootlight_mcp_contract::source_entity::CodeLocateOutputV1_4>(
        &schema_root,
        "code.locate",
        "output",
        "1.4",
    )?;
    write_mcp_tool_schema_version::<QueryAdvancedInput>(
        &schema_root,
        "query.advanced",
        "input",
        "1.4",
    )?;
    write_mcp_tool_schema_version::<rootlight_mcp_contract::source_entity::QueryAdvancedOutputV1_4>(
        &schema_root,
        "query.advanced",
        "output",
        "1.4",
    )?;
    write_mcp_tool_schema_version::<SymbolExplainInput>(
        &schema_root,
        "symbol.explain",
        "input",
        "1.5",
    )?;
    write_mcp_tool_schema_version::<rootlight_mcp_contract::source_entity::SymbolExplainOutputV1_5>(
        &schema_root,
        "symbol.explain",
        "output",
        "1.5",
    )?;
    write_mcp_tool_schema_version::<ChangeImpactInput>(
        &schema_root,
        "change.impact",
        "input",
        "1.5",
    )?;
    write_mcp_tool_schema_version::<rootlight_mcp_contract::source_entity::ChangeImpactOutputV1_5>(
        &schema_root,
        "change.impact",
        "output",
        "1.5",
    )?;
    write_mcp_tool_schema_version::<HistoryCompareInput>(
        &schema_root,
        "history.compare",
        "input",
        "1.5",
    )?;
    write_mcp_tool_schema_version::<rootlight_mcp_contract::source_entity::HistoryCompareOutputV1_5>(
        &schema_root,
        "history.compare",
        "output",
        "1.5",
    )?;
    write_mcp_tool_schema_version::<CodeLocateInput>(&schema_root, "code.locate", "input", "1.5")?;
    write_mcp_tool_schema_version::<rootlight_mcp_contract::source_entity::CodeLocateOutputV1_5>(
        &schema_root,
        "code.locate",
        "output",
        "1.5",
    )?;
    write_mcp_tool_schema_version::<QueryAdvancedInput>(
        &schema_root,
        "query.advanced",
        "input",
        "1.5",
    )?;
    write_mcp_tool_schema_version::<rootlight_mcp_contract::source_entity::QueryAdvancedOutputV1_5>(
        &schema_root,
        "query.advanced",
        "output",
        "1.5",
    )?;
    write_mcp_tool_schema_version::<QueryAdvancedInput>(
        &schema_root,
        "query.advanced",
        "input",
        "1.6",
    )?;
    write_mcp_tool_schema_version::<rootlight_mcp_contract::source_entity::QueryAdvancedOutputV1_6>(
        &schema_root,
        "query.advanced",
        "output",
        "1.6",
    )?;
    write_mcp_tool_schema_version::<SymbolExplainInput>(
        &schema_root,
        "symbol.explain",
        "input",
        "1.6",
    )?;
    write_mcp_tool_schema_version::<rootlight_mcp_contract::source_entity::SymbolExplainOutputV1_6>(
        &schema_root,
        "symbol.explain",
        "output",
        "1.6",
    )?;
    write_mcp_tool_schema_version::<SymbolExplainInput>(
        &schema_root,
        "symbol.explain",
        "input",
        "1.7",
    )?;
    write_mcp_tool_schema_version::<rootlight_mcp_contract::source_entity::SymbolExplainOutputV1_7>(
        &schema_root,
        "symbol.explain",
        "output",
        "1.7",
    )?;
    write_mcp_tool_schema_version::<SymbolExplainInput>(
        &schema_root,
        "symbol.explain",
        "input",
        "1.8",
    )?;
    write_mcp_tool_schema_version::<rootlight_mcp_contract::source_entity::SymbolExplainOutputV1_8>(
        &schema_root,
        "symbol.explain",
        "output",
        "1.8",
    )?;
    write_mcp_tool_schema_version::<CodeLocateInput>(&schema_root, "code.locate", "input", "1.3")?;
    write_mcp_tool_schema_version::<CodeLocateOutputV1_3>(
        &schema_root,
        "code.locate",
        "output",
        "1.3",
    )?;
    write_mcp_tool_schema_version::<QueryAdvancedInput>(
        &schema_root,
        "query.advanced",
        "input",
        "1.3",
    )?;
    write_mcp_tool_schema_version::<QueryAdvancedOutputV1_3>(
        &schema_root,
        "query.advanced",
        "output",
        "1.3",
    )?;
    write_mcp_tool_schema_version::<SymbolExplainInput>(
        &schema_root,
        "symbol.explain",
        "input",
        "1.4",
    )?;
    write_mcp_tool_schema_version::<SymbolExplainOutputV1_4>(
        &schema_root,
        "symbol.explain",
        "output",
        "1.4",
    )?;
    write_mcp_tool_schema_version::<ChangeImpactInput>(
        &schema_root,
        "change.impact",
        "input",
        "1.4",
    )?;
    write_mcp_tool_schema_version::<ChangeImpactOutputV1_4>(
        &schema_root,
        "change.impact",
        "output",
        "1.4",
    )?;
    write_mcp_tool_schema_version::<HistoryCompareInput>(
        &schema_root,
        "history.compare",
        "input",
        "1.4",
    )?;
    write_mcp_tool_schema_version::<HistoryCompareOutputV1_4>(
        &schema_root,
        "history.compare",
        "output",
        "1.4",
    )?;
    write_mcp_tool_schema::<CodeLocateInput>(&schema_root, "code.locate", "input")?;
    write_mcp_tool_schema_version::<CodeLocateInput>(&schema_root, "code.locate", "input", "1.2")?;
    write_mcp_tool_schema_version::<CodeLocateOutputV1_2>(
        &schema_root,
        "code.locate",
        "output",
        "1.2",
    )?;
    write_mcp_tool_schema_version::<SymbolExplainInput>(
        &schema_root,
        "symbol.explain",
        "input",
        "1.3",
    )?;
    write_mcp_tool_schema_version::<SymbolExplainOutputV1_3>(
        &schema_root,
        "symbol.explain",
        "output",
        "1.3",
    )?;
    write_mcp_tool_schema_version::<QueryAdvancedInput>(
        &schema_root,
        "query.advanced",
        "input",
        "1.2",
    )?;
    write_mcp_tool_schema_version::<QueryAdvancedOutputV1_2>(
        &schema_root,
        "query.advanced",
        "output",
        "1.2",
    )?;
    write_mcp_tool_schema::<CodeLocateOutput>(&schema_root, "code.locate", "output")?;
    write_mcp_tool_schema_version::<CodeLocateInput>(&schema_root, "code.locate", "input", "1.1")?;
    write_mcp_tool_schema_version::<CodeLocateOutputV1_1>(
        &schema_root,
        "code.locate",
        "output",
        "1.1",
    )?;
    write_mcp_tool_schema_version::<SymbolExplainInput>(
        &schema_root,
        "symbol.explain",
        "input",
        "1.2",
    )?;
    write_mcp_tool_schema_version::<SymbolExplainOutputV1_2>(
        &schema_root,
        "symbol.explain",
        "output",
        "1.2",
    )?;
    write_mcp_tool_schema_version::<QueryAdvancedInput>(
        &schema_root,
        "query.advanced",
        "input",
        "1.1",
    )?;
    write_mcp_tool_schema_version::<QueryAdvancedOutputV1_1>(
        &schema_root,
        "query.advanced",
        "output",
        "1.1",
    )?;
    write_mcp_tool_schema_version::<ChangeImpactInput>(
        &schema_root,
        "change.impact",
        "input",
        "1.3",
    )?;
    write_mcp_tool_schema_version::<ChangeImpactOutputV1_3>(
        &schema_root,
        "change.impact",
        "output",
        "1.3",
    )?;
    write_mcp_tool_schema_version::<HistoryCompareInput>(
        &schema_root,
        "history.compare",
        "input",
        "1.3",
    )?;
    write_mcp_tool_schema_version::<HistoryCompareOutputV1_3>(
        &schema_root,
        "history.compare",
        "output",
        "1.3",
    )?;
    write_mcp_tool_schema_version::<SymbolExplainInput>(
        &schema_root,
        "symbol.explain",
        "input",
        "1.1",
    )?;
    write_mcp_tool_schema_version::<SymbolExplainOutputV1_1>(
        &schema_root,
        "symbol.explain",
        "output",
        "1.1",
    )?;
    write_mcp_tool_schema::<SourceReadInput>(&schema_root, "source.read", "input")?;
    write_mcp_tool_schema_version::<rootlight_mcp_contract::source_find::SourceFindInput>(
        &schema_root,
        "source.find",
        "input",
        rootlight_mcp_contract::source_find::SOURCE_FIND_VERSION,
    )?;
    write_mcp_tool_schema_version::<rootlight_mcp_contract::source_find::SourceFindOutput>(
        &schema_root,
        "source.find",
        "output",
        rootlight_mcp_contract::source_find::SOURCE_FIND_VERSION,
    )?;
    write_mcp_tool_schema_version::<rootlight_mcp_contract::code_occurrences::CodeOccurrencesInput>(
        &schema_root,
        "code.occurrences",
        "input",
        rootlight_mcp_contract::code_occurrences::CODE_OCCURRENCES_VERSION,
    )?;
    write_mcp_tool_schema_version::<rootlight_mcp_contract::code_occurrences::CodeOccurrencesOutput>(
        &schema_root,
        "code.occurrences",
        "output",
        rootlight_mcp_contract::code_occurrences::CODE_OCCURRENCES_VERSION,
    )?;
    write_mcp_tool_schema_version::<
        rootlight_mcp_contract::source_editorconfig::SourceEditorConfigInput,
    >(
        &schema_root,
        "source.editorconfig",
        "input",
        rootlight_mcp_contract::source_editorconfig::SOURCE_EDITORCONFIG_VERSION,
    )?;
    write_mcp_tool_schema_version::<
        rootlight_mcp_contract::source_editorconfig::SourceEditorConfigOutput,
    >(
        &schema_root,
        "source.editorconfig",
        "output",
        rootlight_mcp_contract::source_editorconfig::SOURCE_EDITORCONFIG_VERSION,
    )?;
    write_mcp_tool_schema::<SourceReadOutput>(&schema_root, "source.read", "output")?;
    write_mcp_tool_schema_version::<SourceReadInput>(&schema_root, "source.read", "input", "1.1")?;
    write_mcp_tool_schema_version::<SourceReadInput>(&schema_root, "source.read", "input", "1.2")?;
    write_mcp_tool_schema_version::<rootlight_mcp_contract::source_text::SourceReadInputV1_3>(
        &schema_root,
        "source.read",
        "input",
        "1.4",
    )?;
    write_mcp_tool_schema_version::<rootlight_mcp_contract::source_recovery::SourceReadOutputV1_4>(
        &schema_root,
        "source.read",
        "output",
        "1.4",
    )?;
    write_mcp_tool_schema_version::<rootlight_mcp_contract::source_text::SourceReadInputV1_3>(
        &schema_root,
        "source.read",
        "input",
        "1.3",
    )?;
    write_mcp_tool_schema_version::<rootlight_mcp_contract::source_text::SourceReadOutputV1_3>(
        &schema_root,
        "source.read",
        "output",
        "1.3",
    )?;
    write_mcp_tool_schema_version::<rootlight_mcp_contract::source_entity::SourceReadOutputV1_2>(
        &schema_root,
        "source.read",
        "output",
        "1.2",
    )?;
    write_mcp_tool_schema_version::<rootlight_mcp_contract::source_entity::SourceReadOutputV1_1>(
        &schema_root,
        "source.read",
        "output",
        "1.1",
    )?;
    write_mcp_tool_schema_version::<CodeLocateInput>(&schema_root, "code.locate", "input", "1.6")?;
    write_mcp_tool_schema_version::<rootlight_mcp_contract::source_entity::CodeLocateOutputV1_6>(
        &schema_root,
        "code.locate",
        "output",
        "1.6",
    )?;
    write_mcp_tool_schema_version::<CodeLocateInput>(&schema_root, "code.locate", "input", "1.7")?;
    write_mcp_tool_schema_version::<rootlight_mcp_contract::source_entity::CodeLocateOutputV1_7>(
        &schema_root,
        "code.locate",
        "output",
        "1.7",
    )?;
    write_mcp_tool_schema_version::<CodeLocateInput>(&schema_root, "code.locate", "input", "1.8")?;
    write_mcp_tool_schema_version::<rootlight_mcp_contract::source_entity::CodeLocateOutputV1_8>(
        &schema_root,
        "code.locate",
        "output",
        "1.8",
    )?;
    write_mcp_tool_schema::<RepoStatusInput>(&schema_root, "repo.status", "input")?;
    write_mcp_tool_schema::<RepoStatusOutputV1_0>(&schema_root, "repo.status", "output")?;
    write_mcp_tool_schema_version::<RepoStatusInput>(&schema_root, "repo.status", "input", "1.1")?;
    write_mcp_tool_schema_version::<RepoStatusOutputV1_1>(
        &schema_root,
        "repo.status",
        "output",
        "1.1",
    )?;
    write_mcp_tool_schema_version::<RepoStatusInput>(&schema_root, "repo.status", "input", "1.2")?;
    write_mcp_tool_schema_version::<RepoStatusOutput>(
        &schema_root,
        "repo.status",
        "output",
        "1.2",
    )?;
    write_mcp_tool_schema_version::<RepoListInput>(&schema_root, "repo.list", "input", "2.0")?;
    write_mcp_tool_schema_version::<RepoListOutput>(&schema_root, "repo.list", "output", "2.0")?;
    write_mcp_tool_schema_version::<SymbolRelationshipsInput>(
        &schema_root,
        "symbol.relationships",
        "input",
        "1.1",
    )?;
    write_mcp_tool_schema_version::<SymbolRelationshipsOutputV1_1>(
        &schema_root,
        "symbol.relationships",
        "output",
        "1.1",
    )?;
    write_mcp_tool_schema::<FlowTraceInput>(&schema_root, "flow.trace", "input")?;
    write_mcp_tool_schema::<FlowTraceOutput>(&schema_root, "flow.trace", "output")?;
    write_mcp_tool_schema::<ChangeImpactInput>(&schema_root, "change.impact", "input")?;
    write_mcp_tool_schema::<ChangeImpactOutputV1_0>(&schema_root, "change.impact", "output")?;
    write_mcp_tool_schema_version::<ChangeImpactInput>(
        &schema_root,
        "change.impact",
        "input",
        "1.1",
    )?;
    write_mcp_tool_schema_version::<ChangeImpactOutputV1_1>(
        &schema_root,
        "change.impact",
        "output",
        "1.1",
    )?;
    write_mcp_tool_schema_version::<ChangeImpactInput>(
        &schema_root,
        "change.impact",
        "input",
        "1.2",
    )?;
    write_mcp_tool_schema_version::<ChangeImpactOutputV1_2>(
        &schema_root,
        "change.impact",
        "output",
        "1.2",
    )?;
    write_mcp_tool_schema_version::<TestsSelectInput>(
        &schema_root,
        "tests.select",
        "input",
        "1.1",
    )?;
    write_mcp_tool_schema_version::<TestsSelectOutputV1_1>(
        &schema_root,
        "tests.select",
        "output",
        "1.1",
    )?;
    write_mcp_tool_schema_version::<ArchitectureOverviewInput>(
        &schema_root,
        "architecture.overview",
        "input",
        "1.1",
    )?;
    write_mcp_tool_schema_version::<ArchitectureOverviewOutputV1_1>(
        &schema_root,
        "architecture.overview",
        "output",
        "1.1",
    )?;
    write_mcp_tool_schema_version::<ArchitectureCyclesInput>(
        &schema_root,
        "architecture.cycles",
        "input",
        "1.1",
    )?;
    write_mcp_tool_schema_version::<ArchitectureCyclesOutputV1_1>(
        &schema_root,
        "architecture.cycles",
        "output",
        "1.1",
    )?;
    write_mcp_tool_schema_version::<CodeDeadInput>(&schema_root, "code.dead", "input", "1.1")?;
    write_mcp_tool_schema_version::<CodeDeadOutputV1_1>(
        &schema_root,
        "code.dead",
        "output",
        "1.1",
    )?;
    write_mcp_tool_schema::<HistoryCompareInputV1_0>(&schema_root, "history.compare", "input")?;
    write_mcp_tool_schema::<HistoryCompareOutputV1_0>(&schema_root, "history.compare", "output")?;
    write_mcp_tool_schema_version::<HistoryCompareInput>(
        &schema_root,
        "history.compare",
        "input",
        "1.1",
    )?;
    write_mcp_tool_schema_version::<HistoryCompareOutputV1_1>(
        &schema_root,
        "history.compare",
        "output",
        "1.1",
    )?;
    write_mcp_tool_schema_version::<HistoryCompareInput>(
        &schema_root,
        "history.compare",
        "input",
        "1.2",
    )?;
    write_mcp_tool_schema_version::<HistoryCompareOutputV1_2>(
        &schema_root,
        "history.compare",
        "output",
        "1.2",
    )?;
    write_mcp_tool_schema::<PlanChangeInputV1_0>(&schema_root, "plan.change", "input")?;
    write_mcp_tool_schema::<PlanChangeOutputV1_0>(&schema_root, "plan.change", "output")?;
    write_mcp_tool_schema_version::<PlanChangeInput>(&schema_root, "plan.change", "input", "1.1")?;
    write_mcp_tool_schema_version::<PlanChangeOutputV1_1>(
        &schema_root,
        "plan.change",
        "output",
        "1.1",
    )?;
    write_mcp_tool_schema::<ContextPackInput>(&schema_root, "context.pack", "input")?;
    write_mcp_tool_schema::<ContextPackOutputV1_0>(&schema_root, "context.pack", "output")?;
    write_mcp_tool_schema_version::<ContextPackInput>(
        &schema_root,
        "context.pack",
        "input",
        "1.1",
    )?;
    write_mcp_tool_schema_version::<ContextPackOutputV1_1>(
        &schema_root,
        "context.pack",
        "output",
        "1.1",
    )?;
    write_mcp_tool_schema::<QueryAdvancedInput>(&schema_root, "query.advanced", "input")?;
    write_mcp_tool_schema::<QueryAdvancedOutput>(&schema_root, "query.advanced", "output")?;
    write_mcp_tool_schema::<QueryBatchInput>(&schema_root, "query.batch", "input")?;
    write_mcp_tool_schema::<QueryBatchOutput>(&schema_root, "query.batch", "output")?;
    Ok(())
}

fn write_schema<T: JsonSchema>(path: &Path) -> Result<(), SchemaError> {
    let schema = SchemaSettings::draft2020_12()
        .for_deserialize()
        .into_generator()
        .into_root_schema_for::<T>();
    write_schema_value(path, schema)
}

fn write_normalized_ir_schema(path: &Path) -> Result<(), SchemaError> {
    let mut schema = SchemaSettings::draft2020_12()
        .for_deserialize()
        .into_generator()
        .into_root_schema_for::<NormalizedIrDocument>();
    // Runtime readers accept supported normalized versions, but each published
    // schema names exactly one contract. The 1.1 through 1.6 artifacts remain frozen.
    let minor = schema
        .as_object_mut()
        .and_then(|object| object.get_mut("$defs"))
        .and_then(|definitions| definitions.pointer_mut("/NormalizedIrVersion/properties/minor"))
        .ok_or_else(|| {
            SchemaError::GeneratedSchemaSemantics(
                "normalized IR schema is missing its exact version marker".to_owned(),
            )
        })?;
    *minor = serde_json::json!({"type": "integer", "const": 7});
    write_schema_value(path, schema)
}

fn write_mcp_tool_schema<T: JsonSchema>(
    schema_root: &Path,
    tool: &str,
    direction: &str,
) -> Result<(), SchemaError> {
    write_mcp_tool_schema_version::<T>(schema_root, tool, direction, "1.0")
}

fn write_mcp_tool_schema_version<T: JsonSchema>(
    schema_root: &Path,
    tool: &str,
    direction: &str,
    version: &str,
) -> Result<(), SchemaError> {
    let mut schema = SchemaSettings::draft2020_12()
        .for_deserialize()
        .into_generator()
        .into_root_schema_for::<T>();
    if direction == "input"
        && let Some(object) = schema.as_object_mut()
    {
        reject_explicit_null_for_optional_properties(object);
        enforce_mcp_input_map_bounds(tool, object);
        if tool == "repo.index" {
            enforce_exact_repo_index_target(object);
        }
    }
    if direction == "output" {
        // Retained contracts cannot acquire extraction semantics through a
        // shared Rust result type. Only the new revisions expose the origin.
        let historical_result = match (tool, version) {
            ("code.locate", "1.0" | "1.1" | "1.2" | "1.3" | "1.4" | "1.5") => Some("LocatedItem"),
            ("source.read", "1.0") => Some("SourceChunk"),
            _ => None,
        };
        if let Some(result) = historical_result {
            schema
                .as_object_mut()
                .and_then(|object| object.get_mut("$defs"))
                .and_then(|definitions| definitions.get_mut(result))
                .and_then(|definition| definition.get_mut("properties"))
                .and_then(serde_json::Value::as_object_mut)
                .ok_or_else(|| {
                    SchemaError::GeneratedSchemaSemantics(
                        "retained source result schema is missing its properties".to_owned(),
                    )
                })?
                .remove("extracted_from");
        }
        schema.insert(
            "type".to_owned(),
            serde_json::Value::String("object".to_owned()),
        );
        if matches!(tool, "change.impact" | "history.compare") && matches!(version, "1.0" | "1.1") {
            // These response contracts predate the IR stylesheet vocabulary.
            // Their schemas must not widen when the shared domain enum grows.
            let variants = schema
                .as_object_mut()
                .and_then(|object| object.get_mut("$defs"))
                .and_then(|definitions| definitions.pointer_mut("/EntityKind/oneOf"))
                .and_then(serde_json::Value::as_array_mut)
                .ok_or_else(|| {
                    SchemaError::GeneratedSchemaSemantics(
                        "retained change schema is missing its entity vocabulary".to_owned(),
                    )
                })?;
            variants.retain(|variant| {
                !matches!(
                    variant.get("const").and_then(serde_json::Value::as_str),
                    Some("style_rule" | "keyframes")
                )
            });
        }
    }
    close_mcp_object_schemas(&mut schema);
    schema.insert(
        "$id".to_owned(),
        format!("https://rootlight.local/schema/mcp/{tool}/{direction}/{version}").into(),
    );
    let file_tool = tool.replace('.', "-");
    write_schema_value(
        &schema_root.join(format!("mcp-{file_tool}-{direction}-{version}.schema.json")),
        schema,
    )
}

fn write_schema_value(path: &Path, mut schema: schemars::Schema) -> Result<(), SchemaError> {
    // An IR vocabulary extension cannot widen a retained MCP contract. These
    // exact revisions introduce source kinds at the agent-facing boundary.
    if path
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .is_some_and(|name| name.starts_with("mcp-"))
        && let Some(variants) = schema
            .as_object_mut()
            .and_then(|object| object.get_mut("$defs"))
            .and_then(|definitions| definitions.pointer_mut("/EntityKind/oneOf"))
            .and_then(serde_json::Value::as_array_mut)
    {
        let name = path
            .file_name()
            .and_then(std::ffi::OsStr::to_str)
            .unwrap_or("");
        let statement_kinds = matches!(
            name,
            "mcp-code-locate-input-1.9.schema.json"
                | "mcp-code-locate-output-1.9.schema.json"
                | "mcp-code-locate-input-1.10.schema.json"
                | "mcp-code-locate-output-1.10.schema.json"
                | "mcp-symbol-explain-input-1.9.schema.json"
                | "mcp-symbol-explain-output-1.9.schema.json"
                | "mcp-query-advanced-input-1.7.schema.json"
                | "mcp-query-advanced-output-1.7.schema.json"
                | "mcp-change-impact-input-1.6.schema.json"
                | "mcp-change-impact-output-1.6.schema.json"
                | "mcp-history-compare-input-1.6.schema.json"
                | "mcp-history-compare-output-1.6.schema.json"
        );
        let binding_kinds = statement_kinds
            || matches!(
                name,
                "mcp-code-locate-input-1.5.schema.json"
                    | "mcp-code-locate-output-1.5.schema.json"
                    | "mcp-code-locate-input-1.6.schema.json"
                    | "mcp-code-locate-output-1.6.schema.json"
                    | "mcp-code-locate-input-1.7.schema.json"
                    | "mcp-code-locate-output-1.7.schema.json"
                    | "mcp-code-locate-input-1.8.schema.json"
                    | "mcp-code-locate-output-1.8.schema.json"
                    | "mcp-query-advanced-input-1.5.schema.json"
                    | "mcp-query-advanced-output-1.5.schema.json"
                    | "mcp-query-advanced-input-1.6.schema.json"
                    | "mcp-query-advanced-output-1.6.schema.json"
                    | "mcp-symbol-explain-input-1.6.schema.json"
                    | "mcp-symbol-explain-output-1.6.schema.json"
                    | "mcp-symbol-explain-input-1.7.schema.json"
                    | "mcp-symbol-explain-output-1.7.schema.json"
                    | "mcp-symbol-explain-input-1.8.schema.json"
                    | "mcp-symbol-explain-output-1.8.schema.json"
            );
        let precise_kinds = matches!(
            name,
            "mcp-code-locate-input-1.8.schema.json"
                | "mcp-code-locate-input-1.10.schema.json"
                | "mcp-code-locate-output-1.10.schema.json"
                | "mcp-code-locate-input-1.9.schema.json"
                | "mcp-code-locate-output-1.9.schema.json"
                | "mcp-symbol-explain-input-1.9.schema.json"
                | "mcp-symbol-explain-output-1.9.schema.json"
                | "mcp-code-locate-output-1.8.schema.json"
                | "mcp-symbol-explain-input-1.8.schema.json"
                | "mcp-symbol-explain-output-1.8.schema.json"
        );
        let precise_output = matches!(
            name,
            "mcp-code-locate-output-1.8.schema.json"
                | "mcp-code-locate-output-1.10.schema.json"
                | "mcp-symbol-explain-output-1.8.schema.json"
                | "mcp-code-locate-output-1.9.schema.json"
                | "mcp-symbol-explain-output-1.9.schema.json"
        );
        let document_kinds = binding_kinds
            || matches!(
                name,
                "mcp-code-locate-input-1.4.schema.json"
                    | "mcp-code-locate-output-1.4.schema.json"
                    | "mcp-query-advanced-input-1.4.schema.json"
                    | "mcp-query-advanced-output-1.4.schema.json"
                    | "mcp-symbol-explain-input-1.5.schema.json"
                    | "mcp-symbol-explain-output-1.5.schema.json"
                    | "mcp-change-impact-input-1.5.schema.json"
                    | "mcp-change-impact-output-1.5.schema.json"
                    | "mcp-history-compare-input-1.5.schema.json"
                    | "mcp-history-compare-output-1.5.schema.json"
            );
        let declaration_kinds = document_kinds
            || matches!(
                name,
                "mcp-code-locate-input-1.3.schema.json"
                    | "mcp-code-locate-output-1.3.schema.json"
                    | "mcp-query-advanced-input-1.3.schema.json"
                    | "mcp-query-advanced-output-1.3.schema.json"
                    | "mcp-symbol-explain-input-1.4.schema.json"
                    | "mcp-symbol-explain-output-1.4.schema.json"
                    | "mcp-change-impact-input-1.4.schema.json"
                    | "mcp-change-impact-output-1.4.schema.json"
                    | "mcp-history-compare-input-1.4.schema.json"
                    | "mcp-history-compare-output-1.4.schema.json"
            );
        let database_query_kinds = declaration_kinds
            || matches!(
                name,
                "mcp-code-locate-input-1.2.schema.json"
                    | "mcp-code-locate-output-1.2.schema.json"
                    | "mcp-symbol-explain-input-1.3.schema.json"
                    | "mcp-symbol-explain-output-1.3.schema.json"
                    | "mcp-query-advanced-input-1.2.schema.json"
                    | "mcp-query-advanced-output-1.2.schema.json"
            );
        let database_kinds = database_query_kinds
            || name.starts_with("mcp-change-impact-output-")
            || name.starts_with("mcp-history-compare-output-");
        let source_kinds = database_query_kinds
            || matches!(
                name,
                "mcp-code-locate-input-1.1.schema.json"
                    | "mcp-code-locate-output-1.1.schema.json"
                    | "mcp-symbol-explain-input-1.2.schema.json"
                    | "mcp-symbol-explain-output-1.2.schema.json"
                    | "mcp-query-advanced-input-1.1.schema.json"
                    | "mcp-query-advanced-output-1.1.schema.json"
                    | "mcp-change-impact-input-1.3.schema.json"
                    | "mcp-change-impact-output-1.3.schema.json"
                    | "mcp-history-compare-input-1.3.schema.json"
                    | "mcp-history-compare-output-1.3.schema.json"
            );
        let stylesheet_kinds = source_kinds
            || matches!(
                name,
                "mcp-change-impact-output-1.2.schema.json"
                    | "mcp-history-compare-output-1.2.schema.json"
            );
        variants.retain(
            |variant| match variant.get("const").and_then(serde_json::Value::as_str) {
                // Change/history expose the IR enum, which already includes bindings.
                Some("import" | "export") => {
                    binding_kinds
                        || name.starts_with("mcp-change-impact-output-")
                        || name.starts_with("mcp-history-compare-output-")
                }
                Some("document_section" | "link_definition") => document_kinds,
                Some("statement_label") => statement_kinds,
                Some("event" | "error_declaration" | "modifier") => declaration_kinds,
                Some("markup_element" | "markup_attribute") => source_kinds,
                Some("style_rule" | "keyframes") => stylesheet_kinds,
                Some("database_object") => database_kinds,
                Some("build_target") => {
                    statement_kinds
                        || matches!(
                            name,
                            "mcp-code-locate-input-1.7.schema.json"
                                | "mcp-code-locate-output-1.7.schema.json"
                                | "mcp-code-locate-input-1.8.schema.json"
                                | "mcp-code-locate-output-1.8.schema.json"
                                | "mcp-query-advanced-input-1.6.schema.json"
                                | "mcp-query-advanced-output-1.6.schema.json"
                                | "mcp-symbol-explain-input-1.7.schema.json"
                                | "mcp-symbol-explain-output-1.7.schema.json"
                                | "mcp-symbol-explain-input-1.8.schema.json"
                                | "mcp-symbol-explain-output-1.8.schema.json"
                        )
                        || name.starts_with("mcp-change-impact-output-")
                        || name.starts_with("mcp-history-compare-output-")
                }
                Some("type" | "configuration") if precise_output => false,
                Some(
                    "namespace" | "class" | "struct" | "enum" | "union" | "type_alias" | "trait"
                    | "interface" | "protocol" | "type_parameter" | "closure" | "constructor"
                    | "property" | "parameter" | "configuration_key",
                ) => {
                    precise_kinds
                        || !(name.starts_with("mcp-code-locate-")
                            || name.starts_with("mcp-symbol-explain-")
                            || name.starts_with("mcp-query-advanced-input-"))
                }
                _ => true,
            },
        );
    }
    if path
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .is_some_and(|name| name.starts_with("mcp-"))
    {
        bound_unsigned_64_bit_schemas(&mut schema);
    }
    let mut bytes = serde_json::to_vec_pretty(&schema).map_err(SchemaError::SerializeJson)?;
    bytes.push(b'\n');
    write_bytes(path, &bytes)
}

fn enforce_exact_repo_index_target(object: &mut serde_json::Map<String, serde_json::Value>) {
    object.insert(
        "oneOf".to_owned(),
        serde_json::json!([
            {
                "required": ["root"],
                "not": {"required": ["repository_id"]}
            },
            {
                "required": ["repository_id"],
                "not": {"required": ["root"]}
            }
        ]),
    );
}

fn enforce_mcp_input_map_bounds(
    tool: &str,
    object: &mut serde_json::Map<String, serde_json::Value>,
) {
    if tool != "repo.index" {
        return;
    }
    let Some(properties) = object
        .get_mut("properties")
        .and_then(serde_json::Value::as_object_mut)
    else {
        return;
    };
    if let Some(requested_tiers) = properties
        .get_mut("requested_tiers")
        .and_then(serde_json::Value::as_object_mut)
    {
        requested_tiers.insert("maxProperties".to_owned(), serde_json::json!(64));
        requested_tiers.insert(
            "propertyNames".to_owned(),
            serde_json::json!({
                "type": "string",
                "minLength": 1,
                "maxLength": 64
            }),
        );
    }
    if let Some(configuration_patch) = properties
        .get_mut("configuration_patch")
        .and_then(serde_json::Value::as_object_mut)
    {
        configuration_patch.insert("maxProperties".to_owned(), serde_json::json!(128));
        configuration_patch.insert(
            "propertyNames".to_owned(),
            serde_json::json!({
                "type": "string",
                "minLength": 1,
                "maxLength": 256
            }),
        );
    }
}

fn bound_unsigned_64_bit_schemas(schema: &mut schemars::Schema) {
    if let Some(object) = schema.as_object_mut() {
        bound_unsigned_64_bit_map(object);
    }
}

fn bound_unsigned_64_bit_value(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Array(values) => {
            for value in values {
                bound_unsigned_64_bit_value(value);
            }
        }
        serde_json::Value::Object(object) => bound_unsigned_64_bit_map(object),
        serde_json::Value::Null
        | serde_json::Value::Bool(_)
        | serde_json::Value::Number(_)
        | serde_json::Value::String(_) => {}
    }
}

fn bound_unsigned_64_bit_map(object: &mut serde_json::Map<String, serde_json::Value>) {
    if object.get("format").and_then(serde_json::Value::as_str) == Some("uint64") {
        object
            .entry("minimum".to_owned())
            .or_insert_with(|| serde_json::json!(0));
        object
            .entry("maximum".to_owned())
            .or_insert_with(|| serde_json::Value::Number(u64::MAX.into()));
    }
    for value in object.values_mut() {
        bound_unsigned_64_bit_value(value);
    }
}

fn close_mcp_object_schemas(schema: &mut schemars::Schema) {
    if let Some(object) = schema.as_object_mut() {
        close_mcp_object_map(object);
    }
}

fn close_mcp_object_value(schema: &mut serde_json::Value) {
    match schema {
        serde_json::Value::Array(values) => {
            for value in values {
                close_mcp_object_value(value);
            }
        }
        serde_json::Value::Object(object) => {
            close_mcp_object_map(object);
        }
        serde_json::Value::Null
        | serde_json::Value::Bool(_)
        | serde_json::Value::Number(_)
        | serde_json::Value::String(_) => {}
    }
}

fn close_mcp_object_map(object: &mut serde_json::Map<String, serde_json::Value>) {
    if object.get("type").and_then(serde_json::Value::as_str) == Some("object")
        && !object.contains_key("additionalProperties")
    {
        if object.contains_key("oneOf")
            || object.contains_key("anyOf")
            || object.contains_key("allOf")
        {
            object.insert(
                "unevaluatedProperties".to_owned(),
                serde_json::Value::Bool(false),
            );
        } else {
            object.insert(
                "additionalProperties".to_owned(),
                serde_json::Value::Bool(false),
            );
        }
    }
    for value in object.values_mut() {
        close_mcp_object_value(value);
    }
}

fn reject_explicit_null_for_optional_properties(
    object: &mut serde_json::Map<String, serde_json::Value>,
) {
    let required: BTreeSet<String> = object
        .get("required")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(serde_json::Value::as_str)
        .map(ToOwned::to_owned)
        .collect();
    if let Some(properties) = object
        .get_mut("properties")
        .and_then(serde_json::Value::as_object_mut)
    {
        for (name, property) in properties {
            if !required.contains(name) {
                remove_null_alternative(property);
            }
            recurse_schema_value(property);
        }
    }

    for keyword in ["$defs", "definitions"] {
        if let Some(definitions) = object
            .get_mut(keyword)
            .and_then(serde_json::Value::as_object_mut)
        {
            for definition in definitions.values_mut() {
                recurse_schema_value(definition);
            }
        }
    }
    if let Some(items) = object.get_mut("items") {
        recurse_schema_value(items);
    }
    for keyword in ["allOf", "anyOf", "oneOf", "prefixItems"] {
        if let Some(alternatives) = object
            .get_mut(keyword)
            .and_then(serde_json::Value::as_array_mut)
        {
            for alternative in alternatives {
                recurse_schema_value(alternative);
            }
        }
    }
}

fn recurse_schema_value(schema: &mut serde_json::Value) {
    if let Some(object) = schema.as_object_mut() {
        reject_explicit_null_for_optional_properties(object);
    }
}

fn remove_null_alternative(schema: &mut serde_json::Value) {
    let Some(object) = schema.as_object_mut() else {
        return;
    };
    let single_type = if let Some(types) = object.get_mut("type") {
        if let Some(types) = types.as_array_mut() {
            types.retain(|kind| kind.as_str() != Some("null"));
            (types.len() == 1).then(|| types[0].clone())
        } else {
            None
        }
    } else {
        None
    };
    if let Some(single_type) = single_type {
        object.insert("type".to_owned(), single_type);
    }
    if let Some(alternatives) = object
        .get_mut("anyOf")
        .and_then(serde_json::Value::as_array_mut)
    {
        alternatives.retain(|alternative| {
            alternative
                .as_object()
                .and_then(|object| object.get("type"))
                .and_then(serde_json::Value::as_str)
                != Some("null")
        });
    }
}

fn validate_generated_json_schemas(
    workspace_root: &Path,
    staged_root: &Path,
) -> Result<(), SchemaError> {
    let schema_root = staged_root.join(SCHEMA_ROOT).join("json");
    validate_all_schema_documents(&schema_root)?;
    let ir_document = |major: u64, minor: u64| {
        serde_json::json!({
            "version": {"major": major, "minor": minor},
            "generation": "gen1_is6sduoy6mt3wwxnzuibgq6rb6zs2jtal4aj2by",
            "producer": {
                "name": "fixture",
                "version": "1.0",
                "configuration_hash": "b3_rc6zkrxh5srdoiia2cydtoqh5ug2jyctujxicstuvgf2yz377y5zl6hbcu"
            },
            "build_context": {
                "digest": "b3_rc6zkrxh5srdoiia2cydtoqh5ug2jyctujxicstuvgf2yz377y5zl6hbcu"
            },
            "coverage": "complete",
            "evidence": "syntax"
        })
    };
    let normalized_ir = read_json_value(
        &workspace_root
            .join(COMPATIBILITY_ROOT)
            .join("ir/1.1/document.json"),
    )?;
    let mut wrong_normalized_minor = normalized_ir.clone();
    wrong_normalized_minor["version"]["minor"] = serde_json::json!(2);
    let mut stylesheet_ir = wrong_normalized_minor.clone();
    stylesheet_ir["entities"][0]["kind"] = serde_json::json!("style_rule");
    let mut keyframes_ir = stylesheet_ir.clone();
    keyframes_ir["entities"][0]["kind"] = serde_json::json!("keyframes");
    let mut downgraded_stylesheet_ir = stylesheet_ir.clone();
    let mut markup_ir = stylesheet_ir.clone();
    markup_ir["version"]["minor"] = serde_json::json!(3);
    markup_ir["entities"][0]["kind"] = serde_json::json!("markup_element");
    let mut attribute_ir = markup_ir.clone();
    attribute_ir["entities"][0]["kind"] = serde_json::json!("markup_attribute");
    let mut declaration_ir = markup_ir.clone();
    declaration_ir["version"]["minor"] = serde_json::json!(4);
    let mut downgraded_markup_ir = markup_ir.clone();
    downgraded_markup_ir["version"]["minor"] = serde_json::json!(2);
    downgraded_stylesheet_ir["version"]["minor"] = serde_json::json!(1);
    let lexical_envelope = read_json_value(
        &workspace_root
            .join(COMPATIBILITY_ROOT)
            .join(LEXICAL_EXTENSION_BASELINE),
    )?;
    let lexical_payload_text = lexical_envelope
        .get("payload")
        .and_then(serde_json::Value::as_str)
        .ok_or(SchemaError::CompatibilityLexicalExtensionFixture)?;
    let lexical_payload: serde_json::Value =
        serde_json::from_str(lexical_payload_text).map_err(|source| {
            SchemaError::ParseCompatibilityFixture {
                path: workspace_root
                    .join(COMPATIBILITY_ROOT)
                    .join(LEXICAL_EXTENSION_BASELINE),
                source,
            }
        })?;
    let mut lexical_wrong_format = lexical_payload.clone();
    lexical_wrong_format["format"] = serde_json::json!("plain_text");
    let mut lexical_overlong_signature = lexical_payload.clone();
    lexical_overlong_signature["text"] = serde_json::json!("x".repeat(4_097));
    lexical_overlong_signature["truncated"] = serde_json::json!(true);
    let mut lexical_overlong_summary = lexical_payload.clone();
    lexical_overlong_summary["kind"] = serde_json::json!("documentation_summary");
    lexical_overlong_summary["format"] = serde_json::json!("plain_text");
    lexical_overlong_summary["text"] = serde_json::json!("x".repeat(513));
    lexical_overlong_summary["truncated"] = serde_json::json!(true);
    let mut lexical_unknown_field = lexical_payload.clone();
    lexical_unknown_field["unknown"] = serde_json::json!(true);
    let mut lexical_unknown_subject_field = lexical_payload.clone();
    lexical_unknown_subject_field["subject"]["unknown"] = serde_json::json!(true);
    let lexical_payload_runtime = lexical_payload_text.to_owned();
    let lexical_wrong_format_runtime =
        serde_json::to_string(&lexical_wrong_format).map_err(SchemaError::SerializeJson)?;
    let lexical_overlong_signature_runtime =
        serde_json::to_string(&lexical_overlong_signature).map_err(SchemaError::SerializeJson)?;
    let lexical_overlong_summary_runtime =
        serde_json::to_string(&lexical_overlong_summary).map_err(SchemaError::SerializeJson)?;
    let lexical_unknown_field_runtime =
        serde_json::to_string(&lexical_unknown_field).map_err(SchemaError::SerializeJson)?;
    let lexical_unknown_subject_field_runtime =
        serde_json::to_string(&lexical_unknown_subject_field)
            .map_err(SchemaError::SerializeJson)?;
    let projection_subject = decode_lexical_evidence(lexical_payload_text)
        .map_err(|_| SchemaError::CompatibilityLexicalExtensionFixture)?
        .subject();
    let projection =
        rootlight_ir::SourceTextProjection::from_source("fn /* comment */ f()", &[0..2, 17..20])
            .map_err(|error| SchemaError::GeneratedSchemaSemantics(error.to_string()))?;
    let projection =
        rootlight_ir::LexicalEvidence::from_source_projection(projection_subject, projection);
    let projection_runtime = rootlight_ir::encode_lexical_evidence(&projection)
        .map_err(|error| SchemaError::GeneratedSchemaSemantics(error.to_string()))?;
    let projection_payload =
        serde_json::to_value(&projection).map_err(SchemaError::SerializeJson)?;
    let mut projection_without_parts = projection_payload.clone();
    projection_without_parts
        .as_object_mut()
        .expect("projection serializes as an object")
        .remove("source_parts");
    let mut projection_truncated = projection_payload.clone();
    projection_truncated["truncated"] = serde_json::json!(true);
    let mut projection_excess_parts = projection_payload.clone();
    projection_excess_parts["source_parts"] = serde_json::json!(vec![
        projection_payload["source_parts"][0].clone(); rootlight_ir::MAX_SIGNATURE_SOURCE_PARTS + 1
    ]);
    let mut cases = vec![
        SchemaSemanticCase::valid_with_runtime(
            "ir-extension-rootlight-lexical-2.schema.json",
            "complete source-mapped signature",
            projection_payload.clone(),
            projection_runtime,
        ),
        SchemaSemanticCase::invalid(
            "ir-extension-rootlight-lexical-1.schema.json",
            "projection cannot masquerade as contiguous evidence",
            projection_payload,
        ),
        SchemaSemanticCase::invalid_with_runtime(
            "ir-extension-rootlight-lexical-2.schema.json",
            "projection requires source parts",
            projection_without_parts.clone(),
            serde_json::to_string(&projection_without_parts).map_err(SchemaError::SerializeJson)?,
        ),
        SchemaSemanticCase::invalid_with_runtime(
            "ir-extension-rootlight-lexical-2.schema.json",
            "projection cannot be truncated",
            projection_truncated.clone(),
            serde_json::to_string(&projection_truncated).map_err(SchemaError::SerializeJson)?,
        ),
        SchemaSemanticCase::invalid_with_runtime(
            "ir-extension-rootlight-lexical-2.schema.json",
            "projection bounds source part count",
            projection_excess_parts.clone(),
            serde_json::to_string(&projection_excess_parts).map_err(SchemaError::SerializeJson)?,
        ),
        SchemaSemanticCase::valid(
            "config-1.0.schema.json",
            "minimal supported configuration",
            serde_json::json!({"version": "1.0"}),
        ),
        SchemaSemanticCase::invalid(
            "config-1.0.schema.json",
            "malformed configuration version",
            serde_json::json!({"version": "invalid"}),
        ),
        SchemaSemanticCase::invalid(
            "config-1.0.schema.json",
            "analysis source-file limit is not part of frozen configuration 1.0",
            serde_json::json!({
                "version": "1.0",
                "analysis": {"max_source_file_bytes": 8_388_608}
            }),
        ),
        SchemaSemanticCase::valid(
            "config-1.1.schema.json",
            "separate response and analysis source limits",
            serde_json::json!({
                "version": "1.1",
                "resources": {"max_source_bytes": 524_288},
                "analysis": {"max_source_file_bytes": 67_108_864}
            }),
        ),
        SchemaSemanticCase::invalid(
            "config-1.1.schema.json",
            "frozen configuration minor cannot use the current schema",
            serde_json::json!({"version": "1.0"}),
        ),
        SchemaSemanticCase::invalid(
            "config-1.1.schema.json",
            "response source limit exceeds its hard ceiling",
            serde_json::json!({
                "version": "1.1",
                "resources": {"max_source_bytes": 524_289}
            }),
        ),
        SchemaSemanticCase::invalid(
            "config-1.1.schema.json",
            "storage policy is not part of frozen configuration 1.1",
            serde_json::json!({
                "version": "1.1",
                "storage": {"retained_generations": 2}
            }),
        ),
        SchemaSemanticCase::valid(
            "config-1.2.schema.json",
            "bounded durable storage policy",
            serde_json::json!({
                "version": "1.2",
                "storage": {
                    "maximum_repository_bytes": 8_589_934_592_u64,
                    "maximum_catalog_bytes": 68_719_476_736_u64,
                    "retained_generations": 2,
                    "minimum_free_disk_bytes": 67_108_864_u64,
                    "source_reservation_factor": 25,
                    "oracle_reservation_factor": 8
                }
            }),
        ),
        SchemaSemanticCase::valid(
            "config-1.3.schema.json",
            "additive configuration minor",
            serde_json::json!({"version": "1.4"}),
        ),
        SchemaSemanticCase::invalid(
            "config-1.2.schema.json",
            "frozen storage configuration rejects current fields",
            serde_json::json!({
                "version": "1.2",
                "storage": {"maximum_repositories": 4_096}
            }),
        ),
        SchemaSemanticCase::valid(
            "config-1.3.schema.json",
            "trusted discovery and repository capacity",
            serde_json::json!({
                "version": "1.3",
                "analysis": {"max_discovery_entries": 1_000_000},
                "storage": {"maximum_repositories": 4_096}
            }),
        ),
        SchemaSemanticCase::invalid(
            "config-1.3.schema.json",
            "discovery capacity exceeds its hard ceiling",
            serde_json::json!({
                "version": "1.3",
                "analysis": {"max_discovery_entries": 1_000_001}
            }),
        ),
        SchemaSemanticCase::invalid(
            "config-1.3.schema.json",
            "repository capacity exceeds its hard ceiling",
            serde_json::json!({
                "version": "1.3",
                "storage": {"maximum_repositories": 4_097}
            }),
        ),
        SchemaSemanticCase::invalid(
            "config-1.2.schema.json",
            "repository storage limit is below its hard minimum",
            serde_json::json!({
                "version": "1.2",
                "storage": {"maximum_repository_bytes": 134_217_727}
            }),
        ),
        SchemaSemanticCase::invalid(
            "config-1.1.schema.json",
            "analysis source-file limit exceeds its hard ceiling",
            serde_json::json!({
                "version": "1.1",
                "analysis": {"max_source_file_bytes": 67_108_865}
            }),
        ),
        SchemaSemanticCase::valid(
            "ir-1.0.schema.json",
            "production IR version",
            ir_document(1, 0),
        ),
        SchemaSemanticCase::valid(
            "ir-1.0.schema.json",
            "additive IR minor",
            ir_document(1, u64::from(u16::MAX)),
        ),
        SchemaSemanticCase::invalid(
            "ir-1.0.schema.json",
            "unsupported IR major zero",
            ir_document(0, 0),
        ),
        SchemaSemanticCase::invalid(
            "ir-1.0.schema.json",
            "unsupported IR major two",
            ir_document(2, 0),
        ),
        SchemaSemanticCase::invalid(
            "ir-1.0.schema.json",
            "overflowing IR minor",
            ir_document(1, u64::from(u16::MAX) + 1),
        ),
        SchemaSemanticCase::invalid("ir-1.0.schema.json", "unsafe producer label", {
            let mut value = ir_document(1, 0);
            value["producer"]["name"] = serde_json::json!("path/shaped");
            value
        }),
        SchemaSemanticCase::valid(
            "ir-1.1.schema.json",
            "normalized fact document",
            normalized_ir,
        ),
        SchemaSemanticCase::valid(
            "ir-1.2.schema.json",
            "stylesheet entity document",
            stylesheet_ir,
        ),
        SchemaSemanticCase::valid("ir-1.3.schema.json", "markup element document", markup_ir),
        SchemaSemanticCase::valid(
            "ir-1.3.schema.json",
            "markup attribute document",
            attribute_ir,
        ),
        SchemaSemanticCase::invalid(
            "ir-1.2.schema.json",
            "markup kind in older vocabulary",
            downgraded_markup_ir.clone(),
        ),
        SchemaSemanticCase::invalid(
            "ir-1.3.schema.json",
            "markup contract version downgrade",
            downgraded_markup_ir,
        ),
        SchemaSemanticCase::valid(
            "ir-1.2.schema.json",
            "keyframes entity document",
            keyframes_ir,
        ),
        SchemaSemanticCase::invalid(
            "ir-1.1.schema.json",
            "stylesheet kind in baseline contract",
            downgraded_stylesheet_ir.clone(),
        ),
        SchemaSemanticCase::invalid(
            "ir-1.2.schema.json",
            "stylesheet contract version downgrade",
            downgraded_stylesheet_ir,
        ),
        SchemaSemanticCase::invalid(
            "ir-1.1.schema.json",
            "unsupported normalized IR minor",
            wrong_normalized_minor,
        ),
        SchemaSemanticCase::valid_with_runtime(
            "ir-extension-rootlight-lexical-1.schema.json",
            "frozen first-party lexical evidence",
            lexical_payload,
            lexical_payload_runtime,
        ),
        SchemaSemanticCase::invalid_with_runtime(
            "ir-extension-rootlight-lexical-1.schema.json",
            "signature uses the summary text format",
            lexical_wrong_format,
            lexical_wrong_format_runtime,
        ),
        SchemaSemanticCase::invalid_with_runtime(
            "ir-extension-rootlight-lexical-1.schema.json",
            "signature exceeds its retained text cap",
            lexical_overlong_signature,
            lexical_overlong_signature_runtime,
        ),
        SchemaSemanticCase::invalid_with_runtime(
            "ir-extension-rootlight-lexical-1.schema.json",
            "documentation summary exceeds its retained text cap",
            lexical_overlong_summary,
            lexical_overlong_summary_runtime,
        ),
        SchemaSemanticCase::invalid_with_runtime(
            "ir-extension-rootlight-lexical-1.schema.json",
            "lexical payload contains an unknown field",
            lexical_unknown_field,
            lexical_unknown_field_runtime,
        ),
        SchemaSemanticCase::invalid_with_runtime(
            "ir-extension-rootlight-lexical-1.schema.json",
            "lexical subject contains an unknown field",
            lexical_unknown_subject_field,
            lexical_unknown_subject_field_runtime,
        ),
        SchemaSemanticCase::valid(
            "mcp-response-metadata-1.0.schema.json",
            "valid response metadata",
            serde_json::json!({
                "repository": "repo1_3hhm6hhk3shhmievg6ra3yjlhp2wuv5v",
                "generation": "gen1_is6sduoy6mt3wwxnzuibgq6rb6zs2jtal4aj2by",
                "coverage": "complete",
                "trust": "untrusted_repository_data"
            }),
        ),
        SchemaSemanticCase::invalid(
            "mcp-response-metadata-1.0.schema.json",
            "invalid repository identifier",
            serde_json::json!({
                "repository": "not-an-id",
                "generation": "gen1_is6sduoy6mt3wwxnzuibgq6rb6zs2jtal4aj2by",
                "coverage": "complete",
                "trust": "untrusted_repository_data"
            }),
        ),
        SchemaSemanticCase::valid(
            "mcp-error-response-1.0.schema.json",
            "bounded public error",
            public_error_fixture(),
        ),
        SchemaSemanticCase::invalid(
            "mcp-error-response-1.0.schema.json",
            "unknown public error field",
            {
                let mut value = public_error_fixture();
                value["error"]["secret"] = serde_json::json!("must be rejected");
                value
            },
        ),
        SchemaSemanticCase::valid(
            "mcp-repo-index-input-1.0.schema.json",
            "repository root indexing request",
            serde_json::json!({"root": "C:/fixture", "mode": "auto", "wait_ms": 1000}),
        ),
        SchemaSemanticCase::invalid(
            "mcp-repo-index-input-1.0.schema.json",
            "repository indexing request has two targets",
            serde_json::json!({
                "root": "C:/fixture",
                "repository_id": "repo1_3hhm6hhk3shhmievg6ra3yjlhp2wuv5v"
            }),
        ),
        SchemaSemanticCase::invalid(
            "mcp-repo-index-input-1.0.schema.json",
            "optional repository wait cannot be null",
            serde_json::json!({"root": "C:/fixture", "wait_ms": null}),
        ),
        SchemaSemanticCase::valid(
            "mcp-repo-index-input-1.3.schema.json",
            "current repository clean-rebuild request",
            serde_json::json!({"root": "C:/fixture", "mode": "rebuild"}),
        ),
        SchemaSemanticCase::invalid(
            "mcp-repo-index-input-1.2.schema.json",
            "retained repository contract rejects clean rebuild",
            serde_json::json!({"root": "C:/fixture", "mode": "rebuild"}),
        ),
        SchemaSemanticCase::valid(
            "mcp-operation-status-input-1.0.schema.json",
            "bounded operation status request",
            serde_json::json!({
                "operation_id": "op1_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "action": "get",
                "wait_ms": 1000
            }),
        ),
        SchemaSemanticCase::invalid(
            "mcp-operation-status-input-1.0.schema.json",
            "optional operation action cannot be null",
            serde_json::json!({
                "operation_id": "op1_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "action": null
            }),
        ),
        SchemaSemanticCase::valid(
            "mcp-code-locate-input-1.0.schema.json",
            "bounded locate request",
            serde_json::json!({
                "repository": {
                    "repository_id": "repo1_3hhm6hhk3shhmievg6ra3yjlhp2wuv5v"
                },
                "query": "publish generation",
                "search_modes": ["exact", "lexical"],
                "max_results": 20
            }),
        ),
        SchemaSemanticCase::invalid(
            "mcp-code-locate-input-1.0.schema.json",
            "locate query is empty",
            serde_json::json!({
                "repository": {
                    "repository_id": "repo1_3hhm6hhk3shhmievg6ra3yjlhp2wuv5v"
                },
                "query": ""
            }),
        ),
        SchemaSemanticCase::invalid(
            "mcp-code-locate-input-1.0.schema.json",
            "optional locate limit cannot be null",
            serde_json::json!({
                "repository": {
                    "repository_id": "repo1_3hhm6hhk3shhmievg6ra3yjlhp2wuv5v"
                },
                "query": "publish",
                "max_results": null
            }),
        ),
        SchemaSemanticCase::valid(
            "mcp-symbol-explain-input-1.0.schema.json",
            "bounded symbol explanation request",
            serde_json::json!({
                "repository": {
                    "repository_id": "repo1_3hhm6hhk3shhmievg6ra3yjlhp2wuv5v"
                },
                "symbol_ids": [
                    "sym1_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                ],
                "include_provenance": "compact"
            }),
        ),
        SchemaSemanticCase::invalid(
            "mcp-symbol-explain-input-1.0.schema.json",
            "symbol explanation requires one identity",
            serde_json::json!({
                "repository": {
                    "repository_id": "repo1_3hhm6hhk3shhmievg6ra3yjlhp2wuv5v"
                },
                "symbol_ids": []
            }),
        ),
        SchemaSemanticCase::valid(
            "mcp-source-read-input-1.0.schema.json",
            "bounded source read by symbol",
            serde_json::json!({
                "repository": {
                    "repository_id": "repo1_3hhm6hhk3shhmievg6ra3yjlhp2wuv5v"
                },
                "references": [{
                    "symbol_id": "sym1_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                }],
                "context_lines_before": 2
            }),
        ),
        SchemaSemanticCase::invalid(
            "mcp-source-read-input-1.0.schema.json",
            "source read requires one selector",
            serde_json::json!({
                "repository": {
                    "repository_id": "repo1_3hhm6hhk3shhmievg6ra3yjlhp2wuv5v"
                },
                "references": []
            }),
        ),
        SchemaSemanticCase::invalid(
            "mcp-source-read-input-1.0.schema.json",
            "source context exceeds the hard ceiling",
            serde_json::json!({
                "repository": {
                    "repository_id": "repo1_3hhm6hhk3shhmievg6ra3yjlhp2wuv5v"
                },
                "references": [{
                    "symbol_id": "sym1_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                }],
                "context_lines_before": 51
            }),
        ),
    ];

    for kind in ["event", "error_declaration", "modifier"] {
        let mut value = declaration_ir.clone();
        value["entities"][0]["kind"] = serde_json::json!(kind);
        cases.push(SchemaSemanticCase::valid(
            "ir-1.4.schema.json",
            "source declaration kind",
            value.clone(),
        ));
        for (minor, schema) in [
            (1, "ir-1.1.schema.json"),
            (2, "ir-1.2.schema.json"),
            (3, "ir-1.3.schema.json"),
        ] {
            value["version"]["minor"] = serde_json::json!(minor);
            cases.push(SchemaSemanticCase::invalid(
                schema,
                "declaration kind in older vocabulary",
                value.clone(),
            ));
            cases.push(SchemaSemanticCase::invalid(
                "ir-1.4.schema.json",
                "declaration version downgrade",
                value.clone(),
            ));
        }
    }
    for kind in ["document_section", "link_definition"] {
        let mut value = declaration_ir.clone();
        value["version"]["minor"] = serde_json::json!(5);
        value["entities"][0]["kind"] = serde_json::json!(kind);
        cases.push(SchemaSemanticCase::valid(
            "ir-1.5.schema.json",
            "authored document entity kind",
            value.clone(),
        ));
        for (minor, schema) in [
            (1, "ir-1.1.schema.json"),
            (2, "ir-1.2.schema.json"),
            (3, "ir-1.3.schema.json"),
            (4, "ir-1.4.schema.json"),
        ] {
            value["version"]["minor"] = serde_json::json!(minor);
            cases.push(SchemaSemanticCase::invalid(
                schema,
                "document entity in older vocabulary",
                value.clone(),
            ));
            cases.push(SchemaSemanticCase::invalid(
                "ir-1.5.schema.json",
                "document version downgrade",
                value.clone(),
            ));
        }
    }
    let mut extracted = declaration_ir.clone();
    let mut label = declaration_ir.clone();
    label["version"]["minor"] = serde_json::json!(7);
    label["entities"][0]["kind"] = serde_json::json!("statement_label");
    cases.push(SchemaSemanticCase::valid(
        "ir-1.7.schema.json",
        "procedure statement label",
        label.clone(),
    ));
    for (minor, schema) in [
        (1, "ir-1.1.schema.json"),
        (2, "ir-1.2.schema.json"),
        (3, "ir-1.3.schema.json"),
        (4, "ir-1.4.schema.json"),
        (5, "ir-1.5.schema.json"),
        (6, "ir-1.6.schema.json"),
    ] {
        label["version"]["minor"] = serde_json::json!(minor);
        cases.push(SchemaSemanticCase::invalid(
            schema,
            "label in older vocabulary",
            label.clone(),
        ));
        cases.push(SchemaSemanticCase::invalid(
            "ir-1.7.schema.json",
            "label version downgrade",
            label.clone(),
        ));
    }
    extracted["version"]["minor"] = serde_json::json!(6);
    let mut container = extracted["files"][0].clone();
    let container_id = rootlight_ids::FileId::from_bytes([240; 20]).to_string();
    container["id"] = serde_json::json!(container_id);
    container["path"] = serde_json::json!("source.container");
    container["evidence"]["source"]["span"]["file"] = serde_json::json!(container_id);
    extracted["source_mappings"][0]["kind"] = serde_json::json!("extracted_from_container");
    extracted["source_mappings"][0]["from"] = extracted["files"][0]["evidence"]["source"].clone();
    extracted["source_mappings"][0]["to"] = container["evidence"]["source"].clone();
    extracted["files"]
        .as_array_mut()
        .expect("authored fixture files")
        .push(container);
    cases.push(SchemaSemanticCase::valid(
        "ir-1.6.schema.json",
        "whole-file extraction dependency",
        extracted.clone(),
    ));
    for minor in 1..=5 {
        extracted["version"]["minor"] = serde_json::json!(minor);
        let schema = match minor {
            1 => "ir-1.1.schema.json",
            2 => "ir-1.2.schema.json",
            3 => "ir-1.3.schema.json",
            4 => "ir-1.4.schema.json",
            _ => "ir-1.5.schema.json",
        };
        cases.push(SchemaSemanticCase::invalid(
            schema,
            "extraction in older vocabulary",
            extracted.clone(),
        ));
        cases.push(SchemaSemanticCase::invalid(
            "ir-1.6.schema.json",
            "extraction version downgrade",
            extracted.clone(),
        ));
    }
    cases.extend(encoded_lexical_schema_cases(projection_subject)?);
    for case in cases {
        let path = schema_root.join(case.schema);
        let schema: serde_json::Value = serde_json::from_slice(&read_bytes(&path)?)
            .map_err(|source| SchemaError::ParseGeneratedJson { path, source })?;
        let validator = jsonschema::draft202012::new(&schema).map_err(|source| {
            SchemaError::CompileGeneratedSchema {
                name: case.schema.to_owned(),
                detail: source.to_string(),
            }
        })?;
        let schema_valid = validator.is_valid(&case.instance);
        let runtime_valid = if let Some(payload) = &case.runtime_payload {
            decode_lexical_evidence(payload).is_ok()
        } else {
            match case.schema {
                "ir-1.0.schema.json" => {
                    let encoded =
                        serde_json::to_vec(&case.instance).map_err(SchemaError::SerializeJson)?;
                    decode_legacy_ir_document(&encoded, &IrLimits::default()).is_ok()
                }
                "ir-1.1.schema.json" => {
                    let encoded =
                        serde_json::to_vec(&case.instance).map_err(SchemaError::SerializeJson)?;
                    matches!(
                        decode_ir_document(
                            &encoded,
                            &IrLimits::default(),
                            &ExtensionSupport::default()
                        ),
                        Ok(IrDocument::NormalizedV1_1(_))
                    )
                }
                "ir-1.2.schema.json" => {
                    let encoded =
                        serde_json::to_vec(&case.instance).map_err(SchemaError::SerializeJson)?;
                    matches!(
                        decode_ir_document(
                            &encoded,
                            &IrLimits::default(),
                            &ExtensionSupport::default()
                        ),
                        Ok(IrDocument::NormalizedV1_2(_))
                    )
                }
                "ir-1.3.schema.json" => {
                    let encoded =
                        serde_json::to_vec(&case.instance).map_err(SchemaError::SerializeJson)?;
                    matches!(
                        decode_ir_document(
                            &encoded,
                            &IrLimits::default(),
                            &ExtensionSupport::default()
                        ),
                        Ok(IrDocument::NormalizedV1_3(_))
                    )
                }
                "ir-1.4.schema.json" => {
                    let encoded =
                        serde_json::to_vec(&case.instance).map_err(SchemaError::SerializeJson)?;
                    matches!(
                        decode_ir_document(
                            &encoded,
                            &IrLimits::default(),
                            &ExtensionSupport::default()
                        ),
                        Ok(IrDocument::NormalizedV1_4(_))
                    )
                }
                "ir-1.6.schema.json" => {
                    let encoded =
                        serde_json::to_vec(&case.instance).map_err(SchemaError::SerializeJson)?;
                    matches!(
                        decode_ir_document(
                            &encoded,
                            &IrLimits::default(),
                            &ExtensionSupport::default()
                        ),
                        Ok(IrDocument::NormalizedV1_6(_))
                    )
                }
                "ir-1.7.schema.json" => {
                    let encoded =
                        serde_json::to_vec(&case.instance).map_err(SchemaError::SerializeJson)?;
                    matches!(
                        decode_ir_document(
                            &encoded,
                            &IrLimits::default(),
                            &ExtensionSupport::default()
                        ),
                        Ok(IrDocument::NormalizedV1_7(_))
                    )
                }
                "ir-1.5.schema.json" => {
                    let encoded =
                        serde_json::to_vec(&case.instance).map_err(SchemaError::SerializeJson)?;
                    matches!(
                        decode_ir_document(
                            &encoded,
                            &IrLimits::default(),
                            &ExtensionSupport::default()
                        ),
                        Ok(IrDocument::NormalizedV1_5(_))
                    )
                }
                _ => case.expected_valid,
            }
        };
        if schema_valid != case.expected_valid || runtime_valid != case.expected_valid {
            return Err(SchemaError::GeneratedSchemaSemantics(format!(
                "{}: {}",
                case.schema, case.description
            )));
        }
    }
    validate_retained_mcp_tool_contracts(workspace_root, &schema_root)?;
    let legacy = serde_json::to_vec(&ir_document(1, 0)).map_err(SchemaError::SerializeJson)?;
    let unsupported = serde_json::to_vec(&ir_document(1, 2)).map_err(SchemaError::SerializeJson)?;
    if !matches!(
        decode_ir_document(&legacy, &IrLimits::default(), &ExtensionSupport::default()),
        Ok(IrDocument::LegacyV1_0(_))
    ) || decode_ir_document(
        &unsupported,
        &IrLimits::default(),
        &ExtensionSupport::default(),
    )
    .is_ok()
    {
        return Err(SchemaError::GeneratedSchemaSemantics(
            "explicit IR dispatch accepted an unsupported minor".to_owned(),
        ));
    }
    Ok(())
}

fn validate_retained_mcp_tool_contracts(
    workspace_root: &Path,
    schema_root: &Path,
) -> Result<(), SchemaError> {
    let fixture =
        read_json_value(&workspace_root.join("tests/fixtures/mcp/1.0/tool-contracts.json"))?;
    let tools = fixture
        .get("tools")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| {
            SchemaError::GeneratedSchemaSemantics(
                "retained MCP tool contracts have no tool array".to_owned(),
            )
        })?;
    let schema_names = [
        (
            "repo.index",
            "mcp-repo-index-input-1.0.schema.json",
            "mcp-repo-index-output-1.0.schema.json",
        ),
        (
            "repo.status",
            "mcp-repo-status-input-1.0.schema.json",
            "mcp-repo-status-output-1.0.schema.json",
        ),
        (
            "repo.list",
            "mcp-repo-list-input-1.0.schema.json",
            "mcp-repo-list-output-1.0.schema.json",
        ),
        (
            "operation.status",
            "mcp-operation-status-input-1.0.schema.json",
            "mcp-operation-status-output-1.0.schema.json",
        ),
        (
            "code.locate",
            "mcp-code-locate-input-1.0.schema.json",
            "mcp-code-locate-output-1.0.schema.json",
        ),
        (
            "symbol.explain",
            "mcp-symbol-explain-input-1.0.schema.json",
            "mcp-symbol-explain-output-1.0.schema.json",
        ),
        (
            "source.read",
            "mcp-source-read-input-1.0.schema.json",
            "mcp-source-read-output-1.0.schema.json",
        ),
        (
            "symbol.relationships",
            "mcp-symbol-relationships-input-1.0.schema.json",
            "mcp-symbol-relationships-output-1.0.schema.json",
        ),
        (
            "flow.trace",
            "mcp-flow-trace-input-1.0.schema.json",
            "mcp-flow-trace-output-1.0.schema.json",
        ),
        (
            "architecture.overview",
            "mcp-architecture-overview-input-1.0.schema.json",
            "mcp-architecture-overview-output-1.0.schema.json",
        ),
        (
            "architecture.cycles",
            "mcp-architecture-cycles-input-1.0.schema.json",
            "mcp-architecture-cycles-output-1.0.schema.json",
        ),
        (
            "code.dead",
            "mcp-code-dead-input-1.0.schema.json",
            "mcp-code-dead-output-1.0.schema.json",
        ),
        (
            "change.impact",
            "mcp-change-impact-input-1.0.schema.json",
            "mcp-change-impact-output-1.0.schema.json",
        ),
        (
            "tests.select",
            "mcp-tests-select-input-1.0.schema.json",
            "mcp-tests-select-output-1.0.schema.json",
        ),
        (
            "history.compare",
            "mcp-history-compare-input-1.0.schema.json",
            "mcp-history-compare-output-1.0.schema.json",
        ),
        (
            "plan.change",
            "mcp-plan-change-input-1.0.schema.json",
            "mcp-plan-change-output-1.0.schema.json",
        ),
        (
            "context.pack",
            "mcp-context-pack-input-1.0.schema.json",
            "mcp-context-pack-output-1.0.schema.json",
        ),
        (
            "query.advanced",
            "mcp-query-advanced-input-1.0.schema.json",
            "mcp-query-advanced-output-1.0.schema.json",
        ),
        (
            "query.batch",
            "mcp-query-batch-input-1.0.schema.json",
            "mcp-query-batch-output-1.0.schema.json",
        ),
    ];

    if tools.len() != schema_names.len() {
        return Err(SchemaError::GeneratedSchemaSemantics(
            "retained MCP tool contract set is incomplete".to_owned(),
        ));
    }
    for (tool_name, input_schema, output_schema) in schema_names {
        let tool = tools
            .iter()
            .find(|tool| tool.get("tool").and_then(serde_json::Value::as_str) == Some(tool_name))
            .ok_or_else(|| {
                SchemaError::GeneratedSchemaSemantics(format!(
                    "retained MCP tool contract is missing {tool_name}"
                ))
            })?;
        for (field, schema_name) in [("input", input_schema), ("output", output_schema)] {
            let instance = tool.get(field).ok_or_else(|| {
                SchemaError::GeneratedSchemaSemantics(format!(
                    "retained MCP {tool_name} contract has no {field}"
                ))
            })?;
            let schema_path = schema_root.join(schema_name);
            let schema: serde_json::Value = serde_json::from_slice(&read_bytes(&schema_path)?)
                .map_err(|source| SchemaError::ParseGeneratedJson {
                    path: schema_path,
                    source,
                })?;
            let validator = jsonschema::draft202012::new(&schema).map_err(|source| {
                SchemaError::CompileGeneratedSchema {
                    name: schema_name.to_owned(),
                    detail: source.to_string(),
                }
            })?;
            if !validator.is_valid(instance)
                || (field == "output" && !validator.is_valid(&public_error_fixture()))
            {
                return Err(SchemaError::GeneratedSchemaSemantics(format!(
                    "retained MCP {tool_name} {field} contract is invalid"
                )));
            }
        }
    }
    Ok(())
}

fn validate_all_schema_documents(schema_root: &Path) -> Result<(), SchemaError> {
    for entry in fs::read_dir(schema_root).map_err(|source| SchemaError::ReadDirectory {
        path: schema_root.to_path_buf(),
        source,
    })? {
        let entry = entry.map_err(|source| SchemaError::ReadDirectory {
            path: schema_root.to_path_buf(),
            source,
        })?;
        let path = entry.path();
        if path.extension().and_then(|extension| extension.to_str()) != Some("json") {
            continue;
        }
        let schema: serde_json::Value =
            serde_json::from_slice(&read_bytes(&path)?).map_err(|source| {
                SchemaError::ParseGeneratedJson {
                    path: path.clone(),
                    source,
                }
            })?;
        jsonschema::draft202012::new(&schema).map_err(|source| {
            SchemaError::CompileGeneratedSchema {
                name: path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .unwrap_or("<non-unicode-schema>")
                    .to_owned(),
                detail: source.to_string(),
            }
        })?;
    }
    Ok(())
}

struct SchemaSemanticCase {
    schema: &'static str,
    description: &'static str,
    instance: serde_json::Value,
    expected_valid: bool,
    runtime_payload: Option<String>,
}

fn encoded_lexical_schema_cases(
    subject: rootlight_ir::FactRef,
) -> Result<Vec<SchemaSemanticCase>, SchemaError> {
    let source = "fn λ𝄞 /* comment */ call()";
    let prefix_end = "fn λ𝄞".encode_utf16().count() * 2;
    let tail_start = "fn λ𝄞 /* comment */ ".encode_utf16().count() * 2;
    let mut cases = Vec::new();
    for encoding in [
        rootlight_ir::SourceTextEncoding::Utf16Le,
        rootlight_ir::SourceTextEncoding::Utf16Be,
    ] {
        let bytes: Vec<u8> = source
            .encode_utf16()
            .flat_map(|unit| match encoding {
                rootlight_ir::SourceTextEncoding::Utf16Le => unit.to_le_bytes(),
                rootlight_ir::SourceTextEncoding::Utf16Be => unit.to_be_bytes(),
            })
            .collect();
        let projection = rootlight_ir::EncodedSourceTextProjection::from_source(
            &bytes,
            encoding,
            &[0..prefix_end, tail_start..bytes.len()],
        )
        .map_err(|error| SchemaError::GeneratedSchemaSemantics(error.to_string()))?;
        let evidence =
            rootlight_ir::LexicalEvidenceV1::from_encoded_source_projection(subject, projection);
        evidence
            .verify_source_bytes(&bytes)
            .map_err(|error| SchemaError::GeneratedSchemaSemantics(error.to_string()))?;
        let payload = serde_json::to_value(&evidence).map_err(SchemaError::SerializeJson)?;
        cases.push(SchemaSemanticCase::valid_with_runtime(
            "ir-extension-rootlight-lexical-4.schema.json",
            "exact UTF-16 fragments retain decoded signature text",
            payload.clone(),
            rootlight_ir::encode_lexical_evidence(&evidence)
                .map_err(|error| SchemaError::GeneratedSchemaSemantics(error.to_string()))?,
        ));
        for schema in [
            "ir-extension-rootlight-lexical-1.schema.json",
            "ir-extension-rootlight-lexical-2.schema.json",
        ] {
            cases.push(SchemaSemanticCase::invalid(
                schema,
                "encoded projection cannot enter a frozen UTF-8 schema",
                payload.clone(),
            ));
        }
        let mut missing_encoding = payload.clone();
        missing_encoding
            .as_object_mut()
            .expect("lexical evidence serializes as an object")
            .remove("source_encoding");
        let mut unknown_encoding = payload.clone();
        unknown_encoding["source_encoding"] = serde_json::json!("utf-8");
        let mut truncated = payload.clone();
        truncated["truncated"] = serde_json::json!(true);
        let mut excess_parts = payload.clone();
        excess_parts["source_parts"] = serde_json::json!(vec![
            payload["source_parts"][0].clone();
            rootlight_ir::MAX_SIGNATURE_SOURCE_PARTS
                + 1
        ]);
        for (description, invalid) in [
            ("encoded projection requires byte order", missing_encoding),
            (
                "encoded projection rejects unknown byte order",
                unknown_encoding,
            ),
            ("encoded projection cannot be truncated", truncated),
            ("encoded projection bounds source part count", excess_parts),
        ] {
            cases.push(SchemaSemanticCase::invalid_with_runtime(
                "ir-extension-rootlight-lexical-4.schema.json",
                description,
                invalid.clone(),
                serde_json::to_string(&invalid).map_err(SchemaError::SerializeJson)?,
            ));
        }
    }
    Ok(cases)
}

impl SchemaSemanticCase {
    fn valid(schema: &'static str, description: &'static str, instance: serde_json::Value) -> Self {
        Self {
            schema,
            description,
            instance,
            expected_valid: true,
            runtime_payload: None,
        }
    }

    fn invalid(
        schema: &'static str,
        description: &'static str,
        instance: serde_json::Value,
    ) -> Self {
        Self {
            schema,
            description,
            instance,
            expected_valid: false,
            runtime_payload: None,
        }
    }

    fn valid_with_runtime(
        schema: &'static str,
        description: &'static str,
        instance: serde_json::Value,
        runtime_payload: String,
    ) -> Self {
        Self {
            schema,
            description,
            instance,
            expected_valid: true,
            runtime_payload: Some(runtime_payload),
        }
    }

    fn invalid_with_runtime(
        schema: &'static str,
        description: &'static str,
        instance: serde_json::Value,
        runtime_payload: String,
    ) -> Self {
        Self {
            schema,
            description,
            instance,
            expected_valid: false,
            runtime_payload: Some(runtime_payload),
        }
    }
}

fn public_error_fixture() -> serde_json::Value {
    serde_json::json!({
        "schema_version": "1.0",
        "error": {
            "code": "INTERNAL",
            "message": "internal operation failed",
            "retryable": false,
            "retry_after_ms": null,
            "repository": null,
            "operation": null,
            "generation": null,
            "details": {},
            "next_actions": []
        }
    })
}

fn generate_manifest(workspace_root: &Path, staged_root: &Path) -> Result<(), SchemaError> {
    let artifacts = expected_artifact_paths();
    let package_versions = package_versions(workspace_root)?;
    let manifest = ArtifactManifest {
        schema_version: MANIFEST_VERSION,
        generators: GeneratorVersions {
            rootlight_json_schema: required_package_version(
                &package_versions,
                "rootlight-json-schema",
            )?,
            prost: required_package_version(&package_versions, "prost")?,
            prost_build: required_package_version(&package_versions, "prost-build")?,
            protoc_bin_vendored: required_package_version(
                &package_versions,
                "protoc-bin-vendored",
            )?,
            schemars: required_package_version(&package_versions, "schemars")?,
        },
        inputs: generation_inputs(workspace_root)?,
        artifacts: artifacts
            .iter()
            .map(|path| {
                Ok(ArtifactRecord {
                    path: path.replace('\\', "/"),
                    blake3: digest_file(&staged_root.join(path))?,
                })
            })
            .collect::<Result<_, _>>()?,
    };
    let mut bytes = serde_json::to_vec_pretty(&manifest).map_err(SchemaError::SerializeJson)?;
    bytes.push(b'\n');
    write_bytes(&staged_root.join(SCHEMA_ROOT).join("manifest.json"), &bytes)
}

fn package_versions(workspace_root: &Path) -> Result<BTreeMap<String, String>, SchemaError> {
    let metadata = MetadataCommand::new()
        .current_dir(workspace_root)
        .exec()
        .map_err(SchemaError::Metadata)?;
    Ok(metadata
        .packages
        .into_iter()
        .map(|package| (package.name.to_string(), package.version.to_string()))
        .collect())
}

fn required_package_version<'a>(
    versions: &'a BTreeMap<String, String>,
    name: &str,
) -> Result<&'a str, SchemaError> {
    versions
        .get(name)
        .map(String::as_str)
        .ok_or_else(|| SchemaError::MissingGeneratorPackage(name.to_owned()))
}

fn generation_inputs(workspace_root: &Path) -> Result<Vec<ArtifactRecord>, SchemaError> {
    let mut paths: Vec<String> = PROTO_FILES
        .iter()
        .map(|name| format!("proto/{name}"))
        .collect();
    paths.extend(
        SCHEMA_PROVENANCE_INPUTS
            .iter()
            .map(|path| (*path).to_owned()),
    );
    paths.extend(
        COMPATIBILITY_FILES
            .iter()
            .map(|name| format!("{COMPATIBILITY_ROOT}/{name}")),
    );
    paths.extend(
        COMPATIBILITY_BASELINES
            .iter()
            .map(|name| format!("{COMPATIBILITY_ROOT}/{name}")),
    );
    paths.extend(
        DAEMON_PROTOCOL_DESCRIPTOR_BASELINES
            .iter()
            .map(|(_, name)| format!("{COMPATIBILITY_ROOT}/{name}")),
    );
    paths.extend(STORAGE_GENERATOR_INPUTS.map(str::to_owned));
    paths.sort();
    paths
        .into_iter()
        .map(|path| {
            Ok(ArtifactRecord {
                blake3: digest_file(&workspace_root.join(&path))?,
                path,
            })
        })
        .collect()
}

fn expected_artifact_paths() -> Vec<String> {
    let mut paths: Vec<String> = GENERATED_RUST_FILES
        .iter()
        .map(|name| format!("{PROTOCOL_GENERATED_ROOT}/{name}"))
        .collect();
    paths.extend([
        format!("{PROTOCOL_GENERATED_ROOT}/mod.rs"),
        format!("{SCHEMA_ROOT}/protobuf/rootlight.desc"),
        format!("{SCHEMA_ROOT}/json/config-1.0.schema.json"),
        format!("{SCHEMA_ROOT}/json/config-1.1.schema.json"),
        format!("{SCHEMA_ROOT}/json/config-1.2.schema.json"),
        format!("{SCHEMA_ROOT}/json/config-1.3.schema.json"),
        format!("{SCHEMA_ROOT}/json/ir-1.0.schema.json"),
        format!("{SCHEMA_ROOT}/json/ir-1.1.schema.json"),
        format!("{SCHEMA_ROOT}/json/ir-1.2.schema.json"),
        format!("{SCHEMA_ROOT}/json/ir-1.3.schema.json"),
        format!("{SCHEMA_ROOT}/json/ir-1.4.schema.json"),
        format!("{SCHEMA_ROOT}/json/ir-1.5.schema.json"),
        format!("{SCHEMA_ROOT}/json/ir-1.6.schema.json"),
        format!("{SCHEMA_ROOT}/json/ir-1.7.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-code-locate-input-1.9.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-code-locate-input-1.10.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-code-locate-output-1.10.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-source-read-input-1.2.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-source-read-output-1.2.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-source-read-input-1.3.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-source-read-input-1.4.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-source-read-output-1.4.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-source-find-input-1.0.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-source-find-output-1.0.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-code-occurrences-input-1.0.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-code-occurrences-output-1.0.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-source-editorconfig-input-1.0.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-source-editorconfig-output-1.0.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-source-find-input-1.1.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-source-find-output-1.1.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-source-read-output-1.3.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-code-locate-output-1.9.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-symbol-explain-input-1.9.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-symbol-explain-output-1.9.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-query-advanced-input-1.7.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-query-advanced-output-1.7.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-change-impact-input-1.6.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-change-impact-output-1.6.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-history-compare-input-1.6.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-history-compare-output-1.6.schema.json"),
        format!("{SCHEMA_ROOT}/json/ir-extension-rootlight-lexical-1.schema.json"),
        format!("{SCHEMA_ROOT}/json/ir-extension-rootlight-lexical-2.schema.json"),
        format!("{SCHEMA_ROOT}/json/ir-extension-rootlight-lexical-4.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-response-metadata-1.0.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-error-response-1.0.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-repo-index-input-1.0.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-repo-index-output-1.0.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-repo-index-input-1.1.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-repo-index-output-1.1.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-repo-index-input-1.2.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-repo-index-output-1.2.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-repo-index-input-1.3.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-repo-index-output-1.3.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-operation-status-input-1.0.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-operation-status-output-1.0.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-operation-status-input-1.1.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-operation-status-output-1.1.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-operation-status-input-1.2.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-operation-status-output-1.2.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-operation-status-input-1.3.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-operation-status-output-1.3.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-operation-status-input-1.4.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-operation-status-output-1.4.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-operation-status-input-1.5.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-operation-status-output-1.5.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-operation-status-input-1.6.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-operation-status-output-1.6.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-code-locate-input-1.0.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-code-locate-input-1.4.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-code-locate-input-1.5.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-code-locate-output-1.5.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-query-advanced-input-1.5.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-query-advanced-output-1.5.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-symbol-explain-input-1.6.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-symbol-explain-output-1.6.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-code-locate-output-1.4.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-query-advanced-input-1.4.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-query-advanced-output-1.4.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-symbol-explain-input-1.5.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-symbol-explain-output-1.5.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-change-impact-input-1.5.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-change-impact-output-1.5.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-history-compare-input-1.5.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-history-compare-output-1.5.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-code-locate-input-1.3.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-code-locate-output-1.3.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-query-advanced-input-1.3.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-query-advanced-output-1.3.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-symbol-explain-input-1.4.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-symbol-explain-output-1.4.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-change-impact-input-1.4.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-change-impact-output-1.4.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-history-compare-input-1.4.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-history-compare-output-1.4.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-code-locate-input-1.2.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-code-locate-output-1.2.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-symbol-explain-input-1.3.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-symbol-explain-output-1.3.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-query-advanced-input-1.2.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-query-advanced-output-1.2.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-code-locate-output-1.0.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-code-locate-input-1.1.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-code-locate-output-1.1.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-symbol-explain-input-1.2.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-symbol-explain-output-1.2.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-query-advanced-input-1.1.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-query-advanced-output-1.1.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-change-impact-input-1.3.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-change-impact-output-1.3.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-history-compare-input-1.3.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-history-compare-output-1.3.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-symbol-explain-input-1.0.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-symbol-explain-output-1.0.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-symbol-explain-input-1.1.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-symbol-explain-output-1.1.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-source-read-input-1.0.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-source-read-output-1.0.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-source-read-input-1.1.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-source-read-output-1.1.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-code-locate-input-1.6.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-code-locate-output-1.6.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-code-locate-input-1.7.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-code-locate-output-1.7.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-code-locate-input-1.8.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-code-locate-output-1.8.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-query-advanced-input-1.6.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-query-advanced-output-1.6.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-symbol-explain-input-1.7.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-symbol-explain-output-1.7.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-symbol-explain-input-1.8.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-symbol-explain-output-1.8.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-repo-status-input-1.0.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-repo-status-output-1.0.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-repo-status-input-1.1.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-repo-status-output-1.1.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-repo-status-input-1.2.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-repo-status-output-1.2.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-repo-list-input-1.0.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-repo-list-output-1.0.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-repo-list-input-2.0.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-repo-list-output-2.0.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-symbol-relationships-input-1.0.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-symbol-relationships-output-1.0.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-symbol-relationships-input-1.1.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-symbol-relationships-output-1.1.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-flow-trace-input-1.0.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-flow-trace-output-1.0.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-change-impact-input-1.0.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-change-impact-output-1.0.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-change-impact-input-1.1.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-change-impact-output-1.1.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-change-impact-input-1.2.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-change-impact-output-1.2.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-tests-select-input-1.0.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-tests-select-output-1.0.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-tests-select-input-1.1.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-tests-select-output-1.1.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-architecture-overview-input-1.0.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-architecture-overview-output-1.0.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-architecture-overview-input-1.1.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-architecture-overview-output-1.1.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-architecture-cycles-input-1.0.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-architecture-cycles-output-1.0.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-architecture-cycles-input-1.1.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-architecture-cycles-output-1.1.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-code-dead-input-1.0.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-code-dead-output-1.0.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-code-dead-input-1.1.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-code-dead-output-1.1.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-history-compare-input-1.0.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-history-compare-output-1.0.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-history-compare-input-1.1.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-history-compare-output-1.1.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-history-compare-input-1.2.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-history-compare-output-1.2.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-plan-change-input-1.0.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-plan-change-output-1.0.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-plan-change-input-1.1.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-plan-change-output-1.1.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-context-pack-input-1.0.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-context-pack-output-1.0.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-context-pack-input-1.1.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-context-pack-output-1.1.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-query-advanced-input-1.0.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-query-advanced-output-1.0.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-query-batch-input-1.0.schema.json"),
        format!("{SCHEMA_ROOT}/json/mcp-query-batch-output-1.0.schema.json"),
    ]);
    paths.sort();
    paths
}

fn update_outputs(workspace_root: &Path, staged_root: &Path) -> Result<(), SchemaError> {
    for relative in expected_output_paths() {
        let source = staged_root.join(&relative);
        let destination = workspace_root.join(&relative);
        let bytes = read_bytes(&source)?;
        write_bytes(&destination, &bytes)?;
    }
    remove_unexpected_outputs(workspace_root)
}

fn check_outputs(workspace_root: &Path, staged_root: &Path) -> Result<(), SchemaError> {
    let expected: BTreeSet<String> = expected_output_paths().into_iter().collect();
    let observed = observed_output_paths(workspace_root)?;
    if expected != observed {
        return Err(SchemaError::OutputSetMismatch {
            missing: expected.difference(&observed).cloned().collect(),
            unexpected: observed.difference(&expected).cloned().collect(),
        });
    }

    for relative in expected {
        let generated = read_bytes(&staged_root.join(&relative))?;
        let checked_in = read_bytes(&workspace_root.join(&relative))?;
        if generated != checked_in {
            return Err(SchemaError::Drift(relative));
        }
    }
    Ok(())
}

fn expected_output_paths() -> Vec<String> {
    let mut paths = expected_artifact_paths();
    paths.push(format!("{SCHEMA_ROOT}/manifest.json"));
    paths.sort();
    paths
}

fn observed_output_paths(workspace_root: &Path) -> Result<BTreeSet<String>, SchemaError> {
    let mut paths = BTreeSet::new();
    collect_files(
        workspace_root,
        &workspace_root.join(PROTOCOL_GENERATED_ROOT),
        &mut paths,
    )?;
    collect_files(
        workspace_root,
        &workspace_root.join(SCHEMA_ROOT),
        &mut paths,
    )?;
    Ok(paths)
}

fn collect_files(
    workspace_root: &Path,
    directory: &Path,
    paths: &mut BTreeSet<String>,
) -> Result<(), SchemaError> {
    if !directory.exists() {
        return Ok(());
    }
    let entries = fs::read_dir(directory).map_err(|source| SchemaError::ReadDirectory {
        path: directory.to_path_buf(),
        source,
    })?;
    for entry in entries {
        let entry = entry.map_err(|source| SchemaError::ReadDirectory {
            path: directory.to_path_buf(),
            source,
        })?;
        let path = entry.path();
        let file_type = entry
            .file_type()
            .map_err(|source| SchemaError::ReadDirectory {
                path: path.clone(),
                source,
            })?;
        if file_type.is_dir() {
            collect_files(workspace_root, &path, paths)?;
        } else if file_type.is_file() {
            let relative = path
                .strip_prefix(workspace_root)
                .map_err(|_| SchemaError::PathOutsideWorkspace(path.clone()))?;
            paths.insert(relative.to_string_lossy().replace('\\', "/"));
        }
    }
    Ok(())
}

fn remove_unexpected_outputs(workspace_root: &Path) -> Result<(), SchemaError> {
    let expected: BTreeSet<String> = expected_output_paths().into_iter().collect();
    for relative in observed_output_paths(workspace_root)? {
        if !expected.contains(&relative) {
            let path = workspace_root.join(&relative);
            fs::remove_file(&path).map_err(|source| SchemaError::Remove { path, source })?;
        }
    }
    Ok(())
}

fn digest_file(path: &Path) -> Result<String, SchemaError> {
    let bytes = read_bytes(path)?;
    Ok(blake3::hash(&bytes).to_hex().to_string())
}

fn read_bytes(path: &Path) -> Result<Vec<u8>, SchemaError> {
    fs::read(path).map_err(|source| SchemaError::Read {
        path: path.to_path_buf(),
        source,
    })
}

fn write_bytes(path: &Path, bytes: &[u8]) -> Result<(), SchemaError> {
    create_parent(path)?;
    fs::write(path, bytes).map_err(|source| SchemaError::Write {
        path: path.to_path_buf(),
        source,
    })
}

fn create_parent(path: &Path) -> Result<(), SchemaError> {
    let parent = path
        .parent()
        .ok_or_else(|| SchemaError::MissingParent(path.to_path_buf()))?;
    fs::create_dir_all(parent).map_err(|source| SchemaError::Write {
        path: parent.to_path_buf(),
        source,
    })
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CompatibilityFixture {
    fixture_version: String,
    contract_version: String,
    disposition: FixtureDisposition,
    configuration: Option<serde_json::Value>,
    mcp_response_metadata: Option<serde_json::Value>,
    ir_document: Option<String>,
    ir: Option<serde_json::Value>,
    protobuf: Option<ProtobufBaselines>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProtobufBaselines {
    descriptor: String,
    wire_fixture: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProtobufWireFixture {
    fixture_version: String,
    message: String,
    wire_hex: String,
    blake3: String,
    expected: ProtocolVersionFixture,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProtocolVersionFixture {
    major: u32,
    minor: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StorageCompatibilityFixture {
    fixture_version: String,
    generation_contract: VersionFixture,
    catalog: SqliteSchemaFixture,
    oracle: SqliteSchemaFixture,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct VersionFixture {
    major: u16,
    minor: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SqliteSchemaFixture {
    application_id: u32,
    schema_version: u32,
    checksum: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum FixtureDisposition {
    DraftLegacy,
    Production,
    UnsupportedMajor,
}

#[derive(Debug, Serialize)]
struct ArtifactManifest<'a> {
    schema_version: &'a str,
    generators: GeneratorVersions<'a>,
    inputs: Vec<ArtifactRecord>,
    artifacts: Vec<ArtifactRecord>,
}

#[derive(Debug, Serialize)]
struct GeneratorVersions<'a> {
    rootlight_json_schema: &'a str,
    prost: &'a str,
    prost_build: &'a str,
    protoc_bin_vendored: &'a str,
    schemars: &'a str,
}

#[derive(Debug, Serialize)]
struct ArtifactRecord {
    path: String,
    blake3: String,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum SchemaError {
    #[error("COMPAT_PROTOBUF_BASELINE_EXISTS: daemon protocol baseline already exists: {0}")]
    ProtocolBaselineAlreadyExists(PathBuf),
    #[error("failed to read Cargo metadata for schema generation")]
    Metadata(#[source] MetadataError),
    #[error("schema generator package is missing from Cargo metadata: {0}")]
    MissingGeneratorPackage(String),
    #[error("failed to locate vendored protoc")]
    VendoredProtoc(#[source] protoc_bin_vendored::Error),
    #[error("failed to create temporary schema directory")]
    CreateTemporaryDirectory(#[source] std::io::Error),
    #[error("protobuf generation failed")]
    CompileProtobuf(#[source] std::io::Error),
    #[error("failed to serialize generated JSON")]
    SerializeJson(#[source] serde_json::Error),
    #[error("failed to parse generated JSON schema at {path}")]
    ParseGeneratedJson {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },
    #[error("failed to compile generated JSON schema {name}: {detail}")]
    CompileGeneratedSchema { name: String, detail: String },
    #[error("SCHEMA_SEMANTICS: generated schema accepted or rejected the wrong fixture for {0}")]
    GeneratedSchemaSemantics(String),
    #[error("failed to parse compatibility fixture at {path}")]
    ParseCompatibilityFixture {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },
    #[error("COMPAT_FIXTURE_VERSION: unsupported compatibility fixture format")]
    UnsupportedCompatibilityFixtureVersion,
    #[error("COMPAT_FIXTURE_SET: expected 0.1, 0.2, 1.0, and 2.0 fixtures, observed {0:?}")]
    CompatibilityFixtureSet(Vec<String>),
    #[error("COMPAT_DISPOSITION: fixture {version} has an invalid compatibility disposition")]
    CompatibilityDispositionMismatch { version: String },
    #[error("COMPAT_CONFIG_MISSING: fixture {version} has no configuration contract")]
    CompatibilityMissingConfiguration { version: String },
    #[error("COMPAT_CONFIG_REJECTED: supported fixture {version} was rejected")]
    CompatibilityConfigurationRejected { version: String },
    #[error(
        "COMPAT_CONFIG_SCHEMA: fixture {version} schema validity did not match expected {expected_valid}"
    )]
    CompatibilityConfigurationSchema {
        version: String,
        expected_valid: bool,
    },
    #[error("COMPAT_EXTENSION_FIXTURE: fixture {version} uses unsupported extension payloads")]
    CompatibilityExtensionFixtureUnsupported { version: String },
    #[error("COMPAT_MCP_MISSING: fixture {version} has no MCP metadata contract")]
    CompatibilityMissingMcpMetadata { version: String },
    #[error("COMPAT_MCP_REJECTED: MCP metadata fixture {version} was rejected")]
    CompatibilityMcpRejected {
        version: String,
        #[source]
        source: serde_json::Error,
    },
    #[error("COMPAT_IR_MISSING: fixture {version} has no normalized IR contract")]
    CompatibilityMissingIrDocument { version: String },
    #[error(
        "COMPAT_IR_VALIDITY: fixture {version} expected valid={expected_valid}, schema={schema_valid}, decode={decode_valid}"
    )]
    CompatibilityIrValidity {
        version: String,
        expected_valid: bool,
        schema_valid: bool,
        decode_valid: bool,
    },
    #[error("COMPAT_LEXICAL_FIXTURE: frozen rootlight.lexical extension fixture is malformed")]
    CompatibilityLexicalExtensionFixture,
    #[error(
        "COMPAT_LEXICAL_VALIDITY: frozen rootlight.lexical extension expected schema=true and decode=true, schema={schema_valid}, decode={decode_valid}"
    )]
    CompatibilityLexicalExtensionValidity {
        schema_valid: bool,
        decode_valid: bool,
    },
    #[error("COMPAT_PROTOBUF_MISSING: fixture {version} has no protobuf baseline")]
    CompatibilityMissingProtobuf { version: String },
    #[error("COMPAT_PROTOBUF_DESCRIPTOR_DECODE: frozen descriptor failed to decode")]
    CompatibilityDescriptorDecode(#[source] prost::DecodeError),
    #[error("COMPAT_PROTOBUF_DESCRIPTOR: frozen descriptor is incompatible: {0}")]
    CompatibilityDescriptor(#[source] crate::protobuf_compatibility::CompatibilityError),
    #[error("COMPAT_PROTOBUF_FIXTURE: frozen wire fixture metadata or digest is invalid")]
    CompatibilityProtobufFixture,
    #[error("COMPAT_PROTOBUF_DECODE: protobuf wire fixture failed to decode")]
    CompatibilityProtobufDecode(#[source] prost::DecodeError),
    #[error("COMPAT_PROTOBUF_SEMANTICS: additive protobuf field changed known values")]
    CompatibilityProtobufSemantics,
    #[error("COMPAT_STORAGE: generation or SQLite schema fingerprint changed")]
    StorageCompatibilityMismatch,
    #[error("COMPAT_MAJOR_ACCEPTED: unsupported major fixture was accepted")]
    CompatibilityExpectedMajorRejection,
    #[error("failed to read generated artifact at {path}")]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("generated Rust artifact is not UTF-8 at {path}")]
    GeneratedRustUtf8 {
        path: PathBuf,
        #[source]
        source: std::string::FromUtf8Error,
    },
    #[error("generated daemon Rustdoc template is missing: {0}")]
    GeneratedRustdocTemplate(&'static str),
    #[error("failed to enumerate generated artifact directory at {path}")]
    ReadDirectory {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to write generated artifact at {path}")]
    Write {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to remove stale generated artifact at {path}")]
    Remove {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("generated artifact has no parent directory: {0}")]
    MissingParent(PathBuf),
    #[error("generated artifact is outside the workspace: {0}")]
    PathOutsideWorkspace(PathBuf),
    #[error("SCHEMA_OUTPUT_SET: missing {missing:?}, unexpected {unexpected:?}")]
    OutputSetMismatch {
        missing: Vec<String>,
        unexpected: Vec<String>,
    },
    #[error("SCHEMA_DRIFT: regenerate changed artifact {0}")]
    Drift(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expected_paths_are_unique_and_sorted() {
        let paths = expected_output_paths();
        let unique: BTreeSet<_> = paths.iter().collect();
        assert_eq!(paths.len(), unique.len());
        assert!(paths.windows(2).all(|pair| pair[0] < pair[1]));
    }

    #[test]
    fn manifest_records_every_non_manifest_artifact() {
        let outputs = expected_output_paths();
        let artifacts = expected_artifact_paths();
        assert_eq!(outputs.len(), artifacts.len() + 1);
        assert!(outputs.contains(&format!("{SCHEMA_ROOT}/manifest.json")));
        assert!(!artifacts.contains(&format!("{SCHEMA_ROOT}/manifest.json")));
        for baseline in STORAGE_COMPATIBILITY_BASELINES {
            assert!(!outputs.contains(&format!("{COMPATIBILITY_ROOT}/{baseline}")));
        }
    }

    #[test]
    fn manifest_inputs_cover_contracts_baselines_and_storage_ledgers() {
        let root = workspace_root().expect("workspace metadata is available");
        let observed: Vec<String> = generation_inputs(&root)
            .expect("manifest inputs digest")
            .into_iter()
            .map(|record| record.path)
            .collect();
        let mut expected: Vec<String> = PROTO_FILES
            .iter()
            .map(|name| format!("proto/{name}"))
            .chain(
                SCHEMA_PROVENANCE_INPUTS
                    .iter()
                    .map(|path| (*path).to_owned()),
            )
            .chain(
                COMPATIBILITY_FILES
                    .iter()
                    .map(|name| format!("{COMPATIBILITY_ROOT}/{name}")),
            )
            .chain(
                COMPATIBILITY_BASELINES
                    .iter()
                    .map(|name| format!("{COMPATIBILITY_ROOT}/{name}")),
            )
            .chain(
                DAEMON_PROTOCOL_DESCRIPTOR_BASELINES
                    .iter()
                    .map(|(_, name)| format!("{COMPATIBILITY_ROOT}/{name}")),
            )
            .chain(STORAGE_GENERATOR_INPUTS.map(str::to_owned))
            .collect();
        expected.sort();

        assert_eq!(observed, expected);
    }

    #[test]
    fn current_storage_schema_matches_the_retained_versioned_fingerprints() {
        let root = workspace_root().expect("workspace metadata is available");
        validate_storage_compatibility(&root)
            .expect("current and retained schema fingerprints agree");
    }

    #[test]
    fn schema_history_requires_a_version_bump_for_checksum_changes() {
        let fixture = |minor, schema_version, checksum: &str| StorageCompatibilityFixture {
            fixture_version: MANIFEST_VERSION.to_owned(),
            generation_contract: VersionFixture { major: 1, minor },
            catalog: SqliteSchemaFixture {
                application_id: 1,
                schema_version,
                checksum: checksum.to_owned(),
            },
            oracle: SqliteSchemaFixture {
                application_id: 2,
                schema_version,
                checksum: checksum.to_owned(),
            },
        };
        let valid = [fixture(0, 1, "old"), fixture(1, 2, "new")];
        let invalid = [fixture(0, 1, "old"), fixture(1, 1, "new")];

        assert!(schema_history_is_valid(&valid, |entry| &entry.oracle));
        assert!(!schema_history_is_valid(&invalid, |entry| &entry.oracle));
    }
}
