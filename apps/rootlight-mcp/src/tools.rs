//! Bounded MCP tool discovery and invocation routing.
//!
//! This module validates both sides of the generic daemon executor boundary
//! and keeps MCP structured content identical to its JSON text mirror.

use std::{fmt, future::Future, io, pin::Pin, sync::Arc};

use rootlight_agent::policy::BudgetLimits;
use rootlight_json_schema::{self as jsonschema, Validator};
use rootlight_mcp_contract::code_occurrences::{CodeOccurrencesInput, CodeOccurrencesOutput};
use rootlight_mcp_contract::source_editorconfig::{
    SourceEditorConfigInput, SourceEditorConfigOutput,
};
use rootlight_mcp_contract::source_find::{SourceFindInput, SourceFindOutput};
use rootlight_mcp_contract::source_recovery::SourceReadOutputV1_4;
use rootlight_mcp_contract::source_text::{
    SourceChunkV1_3, SourceReadInputV1_3, SourceReadOutputV1_3, SourceTextEncodingRequest,
};
use rootlight_mcp_contract::{
    CodeLocateInput, CodeLocateOutput, ContinuationCursor, DetailKey, ErrorCode, ExposureProfile,
    GenerationSelector, McpTool, NextAction, OperationStatusInput, OperationStatusOutput,
    PublicError, PublicErrorBuildError, PublicValue, RepoIndexInput, RepoIndexOutput,
    RepositorySelector, SafeLabel, SourceReadInput, SourceReadOutput, SymbolExplainInput,
    SymbolExplainOutput, ToolResponse, TrustClassification, VerticalTool,
    capability::{
        CapabilityStatus, DISCOVERY_METADATA_KEY, ToolCapability, capability_for,
        discovery_metadata,
    },
    change::{
        ChangeImpactOutputV1_0, ChangeImpactOutputV1_1, ChangeImpactOutputV1_2,
        HistoryCompareOutputV1_0, HistoryCompareOutputV1_1, HistoryCompareOutputV1_2,
        PlanChangeOutputV1_0, PlanChangeOutputV1_1, TestsSelectOutputV1_0, TestsSelectOutputV1_1,
    },
    context::{
        BatchOperation, ContextPackInput, ContextPackOutputV1_0, ContextPackOutputV1_1,
        QueryAdvancedInput, QueryBatchInput,
    },
    intent::{
        ArchitectureCyclesOutputV1_0, ArchitectureCyclesOutputV1_1, ArchitectureOverviewOutputV1_0,
        ArchitectureOverviewOutputV1_1, CodeDeadOutputV1_0, CodeDeadOutputV1_1,
        SymbolRelationshipsOutputV1_0, SymbolRelationshipsOutputV1_1,
    },
    pagination::AuthenticatedCursor,
    repository::{RepoListInput, RepoStatusOutput, RepoStatusOutputV1_0, RepoStatusOutputV1_1},
    source_entity::{
        ChangeImpactOutputV1_3, ChangeImpactOutputV1_4, ChangeImpactOutputV1_5,
        ChangeImpactOutputV1_6, CodeLocateOutputV1_1, CodeLocateOutputV1_2, CodeLocateOutputV1_3,
        CodeLocateOutputV1_4, CodeLocateOutputV1_5, CodeLocateOutputV1_6, CodeLocateOutputV1_7,
        CodeLocateOutputV1_8, CodeLocateOutputV1_9, CodeLocateOutputV1_10, EntityToolResponse,
        HistoryCompareOutputV1_3, HistoryCompareOutputV1_4, HistoryCompareOutputV1_5,
        HistoryCompareOutputV1_6, QueryAdvancedOutputV1_1, QueryAdvancedOutputV1_2,
        QueryAdvancedOutputV1_3, QueryAdvancedOutputV1_4, QueryAdvancedOutputV1_5,
        QueryAdvancedOutputV1_6, QueryAdvancedOutputV1_7, SourceReadOutputV1_1,
        SourceReadOutputV1_2, SymbolExplainOutputV1_2, SymbolExplainOutputV1_3,
        SymbolExplainOutputV1_4, SymbolExplainOutputV1_5, SymbolExplainOutputV1_6,
        SymbolExplainOutputV1_7, SymbolExplainOutputV1_8, SymbolExplainOutputV1_9,
    },
    vertical::{
        OperationStatusOutputV1_0, OperationStatusOutputV1_1, OperationStatusOutputV1_2,
        OperationStatusOutputV1_3, OperationStatusOutputV1_4, OperationStatusOutputV1_5,
        RepoIndexOutputV1_0, RepoIndexOutputV1_1, RepoIndexOutputV1_2, ResponseBudget,
        SymbolExplainOutputV1_0,
    },
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use thiserror::Error;
use tokio::sync::watch;

use super::{
    DEFAULT_MAX_RESPONSE_BYTES, HandlerCapabilities, HandlerFuture, HandlerResponse,
    INVALID_PARAMS, MAX_REQUEST_ID_BYTES, METHOD_NOT_FOUND, OperatingRequest, RequestCancellation,
    RequestHandler, request_meta_is_valid,
};
use crate::advanced::{AdvancedQueryPlan, MAX_ADVANCED_TRAVERSAL, bind_query_parameters};
use crate::batch::{
    BatchPlan, is_batch_allowed, is_batch_allowed_under_profile, mcp_tool_for_batch,
};
use crate::error_mapping::{MappedDomainFailure, public_error, public_error_with_details};

#[cfg(test)]
use rootlight_mcp_contract::context::{BatchTool, QueryAstNode};

const INTERNAL_ERROR: i32 = -32_603;
const MAX_TOOL_NAME_BYTES: usize = 128;
const MAX_REPOSITORY_ROOT_BYTES: usize = 4_096;
const MAX_CONFIGURATION_PATCH_BYTES: usize = 64 * 1_024;
const MAX_LOCATE_QUERY_BYTES: usize = 2_048;
const MAX_REPO_INDEX_ARGUMENT_BYTES: usize = 96 * 1_024;
const MAX_OPERATION_STATUS_ARGUMENT_BYTES: usize = 16 * 1_024;
const MAX_CODE_LOCATE_ARGUMENT_BYTES: usize = 64 * 1_024;
const MAX_SYMBOL_EXPLAIN_ARGUMENT_BYTES: usize = 64 * 1_024;
const MAX_SOURCE_READ_ARGUMENT_BYTES: usize = 64 * 1_024;
// JSON escaping can expand a valid 64 KiB literal sixfold before controls.
const MAX_SOURCE_FIND_ARGUMENT_BYTES: usize = 512 * 1_024;
const MAX_JSON_RPC_RESPONSE_OVERHEAD: usize = (MAX_REQUEST_ID_BYTES * 6) + 256;
const TOOL_CONTRACT_VERSION_META_KEY: &str = "rootlight/toolContractVersion";
const MAX_TOOL_CONTRACT_VERSION_BYTES: usize = 32;
const MAX_TOOL_RESULT_BYTES: usize =
    DEFAULT_MAX_RESPONSE_BYTES - MAX_JSON_RPC_RESPONSE_OVERHEAD - 1;
const MAX_TOOL_RESULT_FIXED_BYTES: usize = 512;
const MAX_TOOL_STRUCTURED_BYTES: usize = (MAX_TOOL_RESULT_BYTES - MAX_TOOL_RESULT_FIXED_BYTES) / 3;

/// Future returned by a vertical tool executor.
pub type ToolExecutionFuture =
    Pin<Box<dyn Future<Output = Result<Map<String, Value>, ToolExecutionError>> + Send + 'static>>;

/// Daemon-backed implementation of the five first-slice tool operations.
///
/// The executor returns the complete tool-specific output envelope. The router
/// validates that object against the advertised output schema before exposing
/// it as MCP structured content.
pub trait ToolExecutor: Send + Sync + 'static {
    /// Executes one schema-validated tool request.
    fn execute(
        &self,
        tool: VerticalTool,
        arguments: Map<String, Value>,
        exposure_profile: ExposureProfile,
        cancellation: RequestCancellation,
    ) -> ToolExecutionFuture;
}

/// Source-free failure returned by an MCP tool executor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolExecutionError {
    kind: ToolExecutionErrorKind,
}

impl ToolExecutionError {
    /// Wraps one checked, source-redacted public error.
    #[must_use]
    pub fn new(error: PublicError) -> Self {
        Self {
            kind: ToolExecutionErrorKind::Public(Box::new(error)),
        }
    }

    /// Creates one source-free internal executor failure.
    #[must_use]
    pub const fn internal(failure: ToolExecutionFailure) -> Self {
        Self {
            kind: ToolExecutionErrorKind::Internal(failure),
        }
    }

    /// Returns the checked public error for an expected domain failure.
    #[must_use]
    pub const fn public_error(&self) -> Option<&PublicError> {
        match &self.kind {
            ToolExecutionErrorKind::Public(error) => Some(error),
            ToolExecutionErrorKind::Internal(_) => None,
        }
    }

    /// Returns the static internal failure classification.
    #[must_use]
    pub const fn failure(&self) -> Option<ToolExecutionFailure> {
        match self.kind {
            ToolExecutionErrorKind::Public(_) => None,
            ToolExecutionErrorKind::Internal(failure) => Some(failure),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ToolExecutionErrorKind {
    Public(Box<PublicError>),
    Internal(ToolExecutionFailure),
}

/// Static executor failure classes that must not expose causal text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ToolExecutionFailure {
    /// The local daemon transport failed.
    Transport,
    /// A daemon response could not be mapped without inventing data.
    InvalidResponse,
    /// The executor itself failed before producing a checked response.
    Executor,
}

impl ToolExecutionFailure {
    const fn message(self) -> &'static str {
        match self {
            Self::Transport => "tool transport failed",
            Self::InvalidResponse => "tool response mapping failed",
            Self::Executor => "tool executor failed",
        }
    }
}

/// Handler that advertises and routes the strict first-slice tool catalog.
pub struct ToolRouter<E> {
    executor: Arc<E>,
    contracts: Arc<[ToolContract]>,
    /// Precomputed `tools/list` payloads, one per profile, indexed by
    /// [`profile_index`]. Building all three once keeps per-request discovery
    /// allocation-free while the negotiated profile stays dynamic.
    list_results: [Map<String, Value>; 3],
    /// Server policy ceiling; the negotiated profile is never served above it.
    ceiling: ExposureProfile,
    /// Read handle to the session-negotiated current profile.
    profile: watch::Receiver<ExposureProfile>,
    invalid_arguments: PublicError,
    resource_exhausted: PublicError,
}

impl<E> ToolRouter<E>
where
    E: ToolExecutor,
{
    /// Compiles every checked input and output schema before the session starts
    /// and serves a single fixed exposure profile.
    ///
    /// This convenience constructor is for transports that do not negotiate a
    /// profile dynamically; it fixes the current profile to `profile` under a
    /// fully permissive [`ExposureProfile::Developer`] ceiling. Use
    /// [`ToolRouter::with_shared_profile`] to serve a session-negotiated profile
    /// under a server policy ceiling.
    ///
    /// # Errors
    ///
    /// Returns [`ToolRegistryError`] when a checked server-owned schema cannot
    /// be parsed, compiled, or represented as an MCP tool definition.
    pub fn new(executor: E, profile: ExposureProfile) -> Result<Self, ToolRegistryError> {
        let (_sender, receiver) = watch::channel(profile);
        Self::with_shared_profile(executor, receiver, ExposureProfile::Developer)
    }

    /// Compiles every checked input and output schema before the session starts.
    ///
    /// The router serves the profile currently held by `profile`, re-clamped to
    /// the server policy `ceiling` on every request. The exposure profile
    /// filters which tools appear in `tools/list` discovery and which calls are
    /// authorized; it never changes tool semantics, limits, or permission
    /// policy. Discovery payloads for all three profiles are precomputed once so
    /// a negotiated profile change does not recompile contracts.
    ///
    /// # Errors
    ///
    /// Returns [`ToolRegistryError`] when a checked server-owned schema cannot
    /// be parsed, compiled, or represented as an MCP tool definition.
    pub fn with_shared_profile(
        executor: E,
        profile: watch::Receiver<ExposureProfile>,
        ceiling: ExposureProfile,
    ) -> Result<Self, ToolRegistryError> {
        let invalid_arguments = public_error(MappedDomainFailure::invalid_argument("arguments"))
            .map_err(ToolRegistryError::BuildPublicError)?;
        let resource_exhausted = public_error(MappedDomainFailure::resource_exhausted())
            .map_err(ToolRegistryError::BuildPublicError)?;
        let mut contracts = Vec::new();
        contracts
            .try_reserve_exact(VerticalTool::ALL.len())
            .map_err(|_| ToolRegistryError::MemoryUnavailable)?;
        for tool in VerticalTool::ALL {
            contracts.push(ToolContract::compile(tool)?);
        }

        // Precompute one discovery payload per profile so a negotiated profile
        // change never recompiles contracts or reallocates definitions.
        let mut list_results = Vec::new();
        list_results
            .try_reserve_exact(ExposureProfile::ALL.len())
            .map_err(|_| ToolRegistryError::MemoryUnavailable)?;
        for candidate in ExposureProfile::ALL {
            let mut definitions = Vec::new();
            definitions
                .try_reserve_exact(contracts.len())
                .map_err(|_| ToolRegistryError::MemoryUnavailable)?;
            for contract in &contracts {
                if profile_exposes_tool(candidate, contract.tool.name()) {
                    definitions.push(
                        serde_json::to_value(&contract.definition)
                            .map_err(ToolRegistryError::SerializeDefinition)?,
                    );
                }
            }
            list_results.push(Map::from_iter([(
                "tools".to_owned(),
                Value::Array(definitions),
            )]));
        }
        let list_results: [Map<String, Value>; 3] = list_results
            .try_into()
            .map_err(|_| ToolRegistryError::MemoryUnavailable)?;

        Ok(Self {
            executor: Arc::new(executor),
            contracts: contracts.into(),
            list_results,
            ceiling,
            profile,
            invalid_arguments,
            resource_exhausted,
        })
    }

    /// Reads the negotiated profile, defensively re-clamping to the ceiling so a
    /// stale or out-of-band write can never widen discovery past server policy.
    fn current_profile(&self) -> ExposureProfile {
        let current = *self.profile.borrow();
        current.clamped_to(self.ceiling)
    }

    fn list_tools(&self, params: Option<Value>) -> HandlerResponse {
        if !list_params_are_valid(params.as_ref()) {
            return HandlerResponse::error(INVALID_PARAMS, "invalid tools/list parameters");
        }
        let index = profile_index(self.current_profile());
        HandlerResponse::Success(self.list_results[index].clone())
    }

    async fn call_tool(
        executor: Arc<E>,
        contracts: Arc<[ToolContract]>,
        profile: ExposureProfile,
        invalid_arguments: PublicError,
        resource_exhausted: PublicError,
        params: Option<Value>,
        cancellation: RequestCancellation,
    ) -> HandlerResponse {
        if cancellation.is_cancelled() {
            return HandlerResponse::Cancelled;
        }
        let DecodedCall {
            name,
            arguments,
            requested_contract_version,
        } = match decode_call_params(params) {
            Ok(decoded) => decoded,
            Err(CallParamsError::Invalid) => {
                return cancel_or(
                    &cancellation,
                    HandlerResponse::error(INVALID_PARAMS, "invalid tools/call parameters"),
                );
            }
            Err(CallParamsError::TaskUnsupported) => {
                return cancel_or(
                    &cancellation,
                    HandlerResponse::error(
                        METHOD_NOT_FOUND,
                        "task augmented tool calls are not supported",
                    ),
                );
            }
        };
        if cancellation.is_cancelled() {
            return HandlerResponse::Cancelled;
        }
        let Some(contract) = contracts
            .iter()
            .find(|contract| contract.tool.name() == name)
        else {
            return cancel_or(
                &cancellation,
                HandlerResponse::error(INVALID_PARAMS, "tool is not available"),
            );
        };
        if !profile_exposes_tool(profile, &name) {
            return cancel_or(
                &cancellation,
                HandlerResponse::error(INVALID_PARAMS, "tool is not available"),
            );
        }
        let Some(selected_version) =
            ContractSelection::select(contract, requested_contract_version.as_deref())
        else {
            let response = unsupported_contract_version_error(contract)
                .and_then(|error| tool_error(contract, ContractSelection::Current, error))
                .unwrap_or_else(|_| internal_tool_error("tool error validation failed"));
            return cancel_or(&cancellation, response);
        };
        let mut arguments_value = Value::Object(arguments);
        let typed_input =
            match validate_contract_input(contract, selected_version, &arguments_value, profile) {
                Ok(input) => input,
                Err(error) => {
                    let error = match error {
                        MaterializedInputError::Invalid { .. } => invalid_arguments,
                        MaterializedInputError::Public(error) => *error,
                    };
                    return cancel_or(
                        &cancellation,
                        tool_error(contract, selected_version, error).unwrap_or_else(|_| {
                            internal_tool_error("tool error validation failed")
                        }),
                    );
                }
            };
        if cancellation.is_cancelled() {
            return HandlerResponse::Cancelled;
        }
        let publication_limits = match publication_limits(&arguments_value, &typed_input) {
            Ok(limits) => limits,
            Err(()) => return internal_tool_error("tool input budget invariant failed"),
        };
        if contract.tool == VerticalTool::SourceRead
            && matches!(
                selected_version,
                ContractSelection::Current | ContractSelection::PreRecovery
            )
        {
            let arguments = arguments_value
                .as_object_mut()
                .expect("arguments are an object");
            if arguments.get("encoding").is_none_or(Value::is_null) {
                arguments.insert("encoding".into(), Value::String("lossless_text".into()));
            }
        }
        let Value::Object(arguments) = arguments_value else {
            return cancel_or(
                &cancellation,
                internal_tool_error("tool input invariant failed"),
            );
        };

        let execution = executor
            .execute(contract.tool, arguments, profile, cancellation.clone())
            .await;
        if cancellation.is_cancelled() {
            return HandlerResponse::Cancelled;
        }
        let output = match execution {
            Ok(output) => output,
            Err(ToolExecutionError {
                kind: ToolExecutionErrorKind::Public(error),
            }) => {
                return cancel_or(
                    &cancellation,
                    tool_error(contract, selected_version, *error)
                        .unwrap_or_else(|_| internal_tool_error("tool error validation failed")),
                );
            }
            Err(ToolExecutionError {
                kind: ToolExecutionErrorKind::Internal(failure),
            }) => {
                return cancel_or(&cancellation, internal_tool_error(failure.message()));
            }
        };
        let mut output = Value::Object(output);
        if selected_version != ContractSelection::Current
            && contract.tool == VerticalTool::OperationStatus
            && output
                .pointer("/data/incremental/invalidation_trace")
                .is_some()
        {
            let Ok(current) =
                select_output_version(contract.tool, ContractSelection::Current, output)
            else {
                return cancel_or(
                    &cancellation,
                    internal_tool_error("tool output version conversion failed"),
                );
            };
            // Projection must not conceal malformed or over-budget decisions
            // in a suffix that the retained trace vocabulary cannot express.
            if !contract
                .output_validator(ContractSelection::Current)
                .is_valid(&current)
                || !typed_output_is_valid(contract.tool, &typed_input, &current)
            {
                return cancel_or(
                    &cancellation,
                    internal_tool_error("tool output failed validation"),
                );
            }
            output = current;
        }
        if selected_version != ContractSelection::Current
            && requires_entity_contract(contract.tool, selected_version, &output)
        {
            if !serialized_json_fits(&output, MAX_TOOL_STRUCTURED_BYTES) {
                return cancel_or(
                    &cancellation,
                    tool_error(contract, selected_version, resource_exhausted)
                        .unwrap_or_else(|_| internal_tool_error("tool error validation failed")),
                );
            }
            let Ok(current) =
                select_output_version(contract.tool, ContractSelection::Current, output)
            else {
                return cancel_or(
                    &cancellation,
                    internal_tool_error("tool output version conversion failed"),
                );
            };
            // Validate the new result before attributing rejection to an old
            // client. Malformed server output is still an internal failure.
            if !contract
                .output_validator(ContractSelection::Current)
                .is_valid(&current)
                || !typed_output_is_valid(contract.tool, &typed_input, &current)
            {
                return cancel_or(
                    &cancellation,
                    internal_tool_error("tool output failed validation"),
                );
            }
            let response = retained_entity_contract_error(contract)
                .and_then(|error| tool_error(contract, selected_version, error))
                .unwrap_or_else(|_| internal_tool_error("tool error validation failed"));
            return cancel_or(&cancellation, response);
        }
        let mut output_value = match select_output_version(contract.tool, selected_version, output)
        {
            Ok(output) => output,
            Err(()) => {
                return cancel_or(
                    &cancellation,
                    internal_tool_error("tool output version conversion failed"),
                );
            }
        };
        match reconcile_published_usage(contract.tool, &mut output_value, publication_limits) {
            Ok(()) => {}
            Err(ToolResultError::Limit) => {
                return cancel_or(
                    &cancellation,
                    tool_error(contract, selected_version, resource_exhausted)
                        .unwrap_or_else(|_| internal_tool_error("tool error validation failed")),
                );
            }
            Err(ToolResultError::Serialize) => {
                return cancel_or(
                    &cancellation,
                    internal_tool_error("tool output accounting failed"),
                );
            }
        }
        if !serialized_json_fits(&output_value, MAX_TOOL_STRUCTURED_BYTES) {
            return cancel_or(
                &cancellation,
                tool_error(contract, selected_version, resource_exhausted)
                    .unwrap_or_else(|_| internal_tool_error("tool error validation failed")),
            );
        }
        if !contract
            .output_validator(selected_version)
            .is_valid(&output_value)
            || !typed_selected_output_is_valid(
                contract.tool,
                selected_version,
                &typed_input,
                &output_value,
            )
        {
            return cancel_or(
                &cancellation,
                internal_tool_error("tool output failed validation"),
            );
        }
        if cancellation.is_cancelled() {
            return HandlerResponse::Cancelled;
        }
        match tool_success(output_value) {
            Ok(response) => cancel_or(&cancellation, response),
            Err(ToolResultError::Limit) => cancel_or(
                &cancellation,
                tool_error(contract, selected_version, resource_exhausted)
                    .unwrap_or_else(|_| internal_tool_error("tool error validation failed")),
            ),
            Err(ToolResultError::Serialize) => cancel_or(
                &cancellation,
                internal_tool_error("tool output serialization failed"),
            ),
        }
    }
}

impl<E> RequestHandler for ToolRouter<E>
where
    E: ToolExecutor,
{
    fn capabilities(&self) -> HandlerCapabilities {
        HandlerCapabilities::tools()
    }

    fn handle(
        &self,
        request: OperatingRequest,
        cancellation: RequestCancellation,
    ) -> HandlerFuture {
        let (method, params) = request.into_method_params();
        match method.as_str() {
            "tools/list" => {
                let response = self.list_tools(params);
                Box::pin(async move { response })
            }
            "tools/call" => {
                let executor = Arc::clone(&self.executor);
                let contracts = Arc::clone(&self.contracts);
                let profile = self.current_profile();
                let invalid_arguments = self.invalid_arguments.clone();
                let resource_exhausted = self.resource_exhausted.clone();
                Box::pin(async move {
                    Self::call_tool(
                        executor,
                        contracts,
                        profile,
                        invalid_arguments,
                        resource_exhausted,
                        params,
                        cancellation,
                    )
                    .await
                })
            }
            _ => Box::pin(async {
                HandlerResponse::error(METHOD_NOT_FOUND, "method is not available")
            }),
        }
    }
}

impl<E> fmt::Debug for ToolRouter<E> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ToolRouter")
            .field("tool_count", &self.contracts.len())
            .finish_non_exhaustive()
    }
}

struct ToolContract {
    tool: VerticalTool,
    definition: ToolDefinition,
    input_validator: Validator,
    pre_label_input_validator: Option<Validator>,
    recent_input_validator: Option<Validator>,
    previous_input_validator: Option<Validator>,
    legacy_input_validator: Option<Validator>,
    second_legacy_input_validator: Option<Validator>,
    third_legacy_input_validator: Option<Validator>,
    fourth_legacy_input_validator: Option<Validator>,
    fifth_legacy_input_validator: Option<Validator>,
    initial_input_validator: Option<Validator>,
    output_validator: Validator,
    pre_recovery_input_validator: Option<Validator>,
    pre_recovery_output_validator: Option<Validator>,
    pre_activity_output_validator: Option<Validator>,
    pre_label_output_validator: Option<Validator>,
    recent_output_validator: Option<Validator>,
    previous_output_validator: Option<Validator>,
    legacy_output_validator: Option<Validator>,
    second_legacy_output_validator: Option<Validator>,
    third_legacy_output_validator: Option<Validator>,
    fourth_legacy_output_validator: Option<Validator>,
    fifth_legacy_output_validator: Option<Validator>,
    initial_output_validator: Option<Validator>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ContractSelection {
    Current,
    PreRecovery,
    PreActivity,
    PreLabel,
    Recent,
    Previous,
    Legacy,
    SecondLegacy,
    ThirdLegacy,
    FourthLegacy,
    FifthLegacy,
    Initial,
}

impl ContractSelection {
    fn select(contract: &ToolContract, requested: Option<&str>) -> Option<Self> {
        match requested {
            None => Some(Self::Current),
            Some(requested) if requested == contract.tool.contract_version() => Some(Self::Current),
            Some(requested)
                if contract.tool.pre_recovery_contract_version() == Some(requested)
                    && contract.pre_recovery_output_validator.is_some() =>
            {
                Some(Self::PreRecovery)
            }
            Some(requested)
                if contract.tool.pre_activity_contract_version() == Some(requested)
                    && contract.pre_activity_output_validator.is_some() =>
            {
                Some(Self::PreActivity)
            }
            Some(requested)
                if contract.tool.pre_label_contract_version() == Some(requested)
                    && contract.pre_label_output_validator.is_some() =>
            {
                Some(Self::PreLabel)
            }
            Some(requested)
                if contract.tool.recent_contract_version() == Some(requested)
                    && contract.recent_output_validator.is_some() =>
            {
                Some(Self::Recent)
            }
            Some(requested)
                if contract.tool.previous_contract_version() == Some(requested)
                    && contract.previous_output_validator.is_some() =>
            {
                Some(Self::Previous)
            }
            Some(requested)
                if contract.tool.legacy_contract_version() == Some(requested)
                    && contract.legacy_output_validator.is_some() =>
            {
                Some(Self::Legacy)
            }
            Some(requested)
                if contract.tool.second_legacy_contract_version() == Some(requested)
                    && contract.second_legacy_output_validator.is_some() =>
            {
                Some(Self::SecondLegacy)
            }
            Some(requested)
                if contract.tool.third_legacy_contract_version() == Some(requested)
                    && contract.third_legacy_output_validator.is_some() =>
            {
                Some(Self::ThirdLegacy)
            }
            Some(requested)
                if contract.tool.fourth_legacy_contract_version() == Some(requested)
                    && contract.fourth_legacy_output_validator.is_some() =>
            {
                Some(Self::FourthLegacy)
            }
            Some(requested)
                if contract.tool.fifth_legacy_contract_version() == Some(requested)
                    && contract.fifth_legacy_output_validator.is_some() =>
            {
                Some(Self::FifthLegacy)
            }
            Some(requested)
                if contract.tool.initial_contract_version() == Some(requested)
                    && contract.initial_output_validator.is_some() =>
            {
                Some(Self::Initial)
            }
            Some(_) => None,
        }
    }

    const fn schema_version(self, tool: VerticalTool) -> &'static str {
        match self {
            Self::Current => tool.contract_version(),
            Self::PreRecovery => tool
                .pre_recovery_contract_version()
                .expect("pre-recovery selection requires a retained version"),
            Self::PreActivity => tool
                .pre_activity_contract_version()
                .expect("pre-activity selection requires a retained version"),
            Self::PreLabel => tool
                .pre_label_contract_version()
                .expect("pre-label selection requires a retained version"),
            Self::Recent => tool
                .recent_contract_version()
                .expect("recent selection requires a retained version"),
            Self::Previous => tool
                .previous_contract_version()
                .expect("previous selection requires a retained version"),
            Self::Legacy => tool
                .legacy_contract_version()
                .expect("legacy selection requires a retained version"),
            Self::SecondLegacy => tool
                .second_legacy_contract_version()
                .expect("second legacy selection requires a retained version"),
            Self::ThirdLegacy => tool
                .third_legacy_contract_version()
                .expect("third legacy selection requires a retained version"),
            Self::FourthLegacy => tool
                .fourth_legacy_contract_version()
                .expect("fourth legacy selection requires a retained version"),
            Self::FifthLegacy => tool
                .fifth_legacy_contract_version()
                .expect("fifth legacy selection requires a retained version"),
            Self::Initial => tool
                .initial_contract_version()
                .expect("initial selection requires a retained version"),
        }
    }

    const fn error_schema_version(self, tool: VerticalTool) -> &'static str {
        if matches!(self, Self::Current) && matches!(tool, VerticalTool::RepoList) {
            rootlight_mcp_contract::MCP_SCHEMA_VERSION
        } else {
            self.schema_version(tool)
        }
    }
}

/// Controls how unresolved batch bindings participate in capability admission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CapabilityBindingPolicy {
    /// Validates concrete input values after bindings have been materialized.
    Materialized,
    /// Rejects a binding when its eventual value could select a restricted rule.
    RejectUnprovenRestrictedBindings,
}

/// Stable classification for a rejected capability field or value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CapabilityRejectionReason {
    /// A field is declared unsupported.
    UnsupportedField,
    /// One concrete field value is declared unsupported.
    UnsupportedValue,
    /// A field is blocked pending a complete implementation.
    BlockedField,
    /// Individually supported values cannot be combined in one request.
    UnsupportedCombination,
    /// An unresolved binding could select a restricted value.
    UnprovenBoundValue,
    /// A binding reached validation before it was materialized.
    UnresolvedBinding,
}

impl CapabilityRejectionReason {
    const fn public_name(self) -> &'static str {
        match self {
            Self::UnsupportedField => "unsupported_field",
            Self::UnsupportedValue => "unsupported_value",
            Self::BlockedField => "blocked_field",
            Self::UnsupportedCombination => "unsupported_combination",
            Self::UnprovenBoundValue => "unproven_bound_value",
            Self::UnresolvedBinding => "unresolved_binding",
        }
    }
}

/// Source-free capability rejection produced before tool execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CapabilityAdmissionError {
    code: ErrorCode,
    registry_path: String,
    instance_path: String,
    reason: CapabilityRejectionReason,
}

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "accessors support static batch preflight diagnostics and focused tests"
    )
)]
impl CapabilityAdmissionError {
    /// Returns the stable public error code selected by the capability registry.
    #[must_use]
    pub(crate) const fn code(&self) -> ErrorCode {
        self.code
    }

    /// Returns the generated-schema path used to resolve the capability rule.
    #[must_use]
    pub(crate) fn registry_path(&self) -> &str {
        &self.registry_path
    }

    /// Returns the concrete input path, including array indices.
    #[must_use]
    pub(crate) fn instance_path(&self) -> &str {
        &self.instance_path
    }

    /// Returns the stable rejection classification.
    #[must_use]
    pub(crate) const fn reason(&self) -> CapabilityRejectionReason {
        self.reason
    }

    /// Builds the checked public error, optionally beneath a caller-owned path.
    ///
    /// # Errors
    ///
    /// Returns an error if the combined diagnostic path exceeds public bounds.
    pub(crate) fn to_public_error(
        &self,
        path_prefix: Option<&str>,
    ) -> Result<PublicError, PublicErrorBuildError> {
        let field_path = match (path_prefix, self.instance_path.is_empty()) {
            (Some(prefix), false) => format!("{prefix}.{}", self.instance_path),
            (Some(prefix), true) => prefix.to_owned(),
            (None, false) => self.instance_path.clone(),
            (None, true) => "arguments".to_owned(),
        };
        let failure = match self.code {
            ErrorCode::UnsupportedCapability => {
                MappedDomainFailure::unsupported_capability("arguments")
            }
            ErrorCode::OperatorForbidden => MappedDomainFailure::operator_forbidden("arguments"),
            ErrorCode::BindingInvalid => MappedDomainFailure::binding_invalid(),
            _ => unreachable!("capability rules emit only mapped capability error families"),
        };
        public_error_with_details(
            failure,
            [
                (
                    DetailKey::parse("field_path").expect("static detail key is valid"),
                    PublicValue::Label(SafeLabel::parse(&field_path)?),
                ),
                (
                    DetailKey::parse("capability_reason").expect("static detail key is valid"),
                    PublicValue::Label(
                        SafeLabel::parse(self.reason.public_name())
                            .expect("static capability reason is valid"),
                    ),
                ),
            ],
        )
    }
}

#[derive(Debug)]
struct PendingCapabilityValue<'a> {
    value: &'a Value,
    registry_path: String,
    instance_path: String,
}

/// Validates all explicit input leaves against the canonical capability registry.
pub(crate) fn validate_capability_input(
    tool: VerticalTool,
    arguments: &Value,
    binding_policy: CapabilityBindingPolicy,
) -> Result<(), CapabilityAdmissionError> {
    validate_capability_invariants(tool, arguments)?;
    let capability = capability_for(catalog_tool(tool));
    let mut pending = vec![PendingCapabilityValue {
        value: arguments,
        registry_path: String::new(),
        instance_path: String::new(),
    }];

    while let Some(current) = pending.pop() {
        match current.value {
            Value::Object(object) if is_batch_binding(object) => match binding_policy {
                CapabilityBindingPolicy::Materialized => {
                    return Err(CapabilityAdmissionError {
                        code: ErrorCode::BindingInvalid,
                        registry_path: current.registry_path,
                        instance_path: current.instance_path,
                        reason: CapabilityRejectionReason::UnresolvedBinding,
                    });
                }
                CapabilityBindingPolicy::RejectUnprovenRestrictedBindings => {
                    validate_unresolved_binding(capability, &current)?;
                }
            },
            Value::Object(object) if object.is_empty() => {
                validate_capability_leaf(capability, &current, None)?;
            }
            Value::Object(object) => {
                let mut entries: Vec<_> = object.iter().collect();
                entries.sort_unstable_by_key(|(name, _)| *name);
                for (name, value) in entries.into_iter().rev() {
                    pending.push(PendingCapabilityValue {
                        value,
                        registry_path: join_object_path(&current.registry_path, name),
                        instance_path: join_object_path(&current.instance_path, name),
                    });
                }
            }
            Value::Array(items) if items.is_empty() => {
                validate_capability_leaf(capability, &current, None)?;
            }
            Value::Array(items) => {
                for (index, value) in items.iter().enumerate().rev() {
                    pending.push(PendingCapabilityValue {
                        value,
                        registry_path: format!("{}[]", current.registry_path),
                        instance_path: join_object_path(&current.instance_path, &index.to_string()),
                    });
                }
            }
            value => {
                let canonical = canonical_capability_value(value);
                validate_capability_leaf(capability, &current, canonical.as_deref())?;
            }
        }
    }

    Ok(())
}

fn validate_capability_invariants(
    tool: VerticalTool,
    arguments: &Value,
) -> Result<(), CapabilityAdmissionError> {
    if tool == VerticalTool::CodeLocate
        && arguments
            .get("search_modes")
            .and_then(Value::as_array)
            .is_some_and(|modes| {
                modes.len() > 1
                    && modes
                        .iter()
                        .all(|mode| matches!(mode.as_str(), Some("exact" | "lexical")))
            })
    {
        return Err(CapabilityAdmissionError {
            code: ErrorCode::UnsupportedCapability,
            registry_path: "search_modes".to_owned(),
            instance_path: "search_modes".to_owned(),
            reason: CapabilityRejectionReason::UnsupportedCombination,
        });
    }
    Ok(())
}

fn validate_unresolved_binding(
    capability: &ToolCapability,
    current: &PendingCapabilityValue<'_>,
) -> Result<(), CapabilityAdmissionError> {
    let field_rule = capability.disposition(&current.registry_path, None);
    let value_rules: Vec<_> = capability
        .rules
        .iter()
        .filter(|rule| rule.path == current.registry_path && rule.value.is_some())
        .collect();
    let field_is_restricted = matches!(
        field_rule.status,
        CapabilityStatus::UnsupportedStableError | CapabilityStatus::Blocked
    );
    if !value_rules.is_empty()
        && (field_is_restricted
            || value_rules
                .iter()
                .any(|rule| rule.status != CapabilityStatus::Implemented))
    {
        return Err(CapabilityAdmissionError {
            code: ErrorCode::UnsupportedCapability,
            registry_path: current.registry_path.clone(),
            instance_path: current.instance_path.clone(),
            reason: CapabilityRejectionReason::UnprovenBoundValue,
        });
    }
    if let Some(error) =
        capability_rejection(current, field_rule.status, field_rule.error_code, false)
    {
        return Err(error);
    }

    Ok(())
}

fn validate_capability_leaf(
    capability: &ToolCapability,
    current: &PendingCapabilityValue<'_>,
    value: Option<&str>,
) -> Result<(), CapabilityAdmissionError> {
    if current.registry_path.is_empty() {
        return Ok(());
    }
    let rule = capability.disposition(&current.registry_path, value);
    match capability_rejection(current, rule.status, rule.error_code, rule.value.is_some()) {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

fn capability_rejection(
    current: &PendingCapabilityValue<'_>,
    status: CapabilityStatus,
    error_code: Option<ErrorCode>,
    value_specific: bool,
) -> Option<CapabilityAdmissionError> {
    let (code, reason) = match status {
        CapabilityStatus::Implemented | CapabilityStatus::FallbackLimited => return None,
        CapabilityStatus::UnsupportedStableError => (
            error_code.expect("unsupported capability rules declare a stable error code"),
            if value_specific {
                CapabilityRejectionReason::UnsupportedValue
            } else {
                CapabilityRejectionReason::UnsupportedField
            },
        ),
        CapabilityStatus::Blocked => (
            ErrorCode::UnsupportedCapability,
            CapabilityRejectionReason::BlockedField,
        ),
    };
    Some(CapabilityAdmissionError {
        code,
        registry_path: current.registry_path.clone(),
        instance_path: current.instance_path.clone(),
        reason,
    })
}

fn is_batch_binding(object: &Map<String, Value>) -> bool {
    serde_json::from_value::<rootlight_mcp_contract::context::BatchBinding>(Value::Object(
        object.clone(),
    ))
    .is_ok()
}

fn join_object_path(parent: &str, child: &str) -> String {
    if parent.is_empty() {
        child.to_owned()
    } else {
        format!("{parent}.{child}")
    }
}

fn canonical_capability_value(value: &Value) -> Option<String> {
    match value {
        Value::Null => Some("null".to_owned()),
        Value::Bool(value) => Some(value.to_string()),
        Value::Number(value) => Some(value.to_string()),
        Value::String(value) => Some(value.clone()),
        Value::Array(_) | Value::Object(_) => None,
    }
}

/// Reusable pre-execution validator for dynamic batch child requests.
///
/// It compiles the same checked contracts and invokes the same byte, JSON
/// Schema, typed decoding, and cross-field checks as the direct `tools/call`
/// path.
pub(crate) struct MaterializedToolValidator {
    contracts: Arc<[ToolContract]>,
}

impl MaterializedToolValidator {
    /// Compiles the checked catalog used by dynamic child validation.
    pub(crate) fn compile() -> Result<Self, ToolRegistryError> {
        let mut contracts = Vec::new();
        contracts
            .try_reserve_exact(VerticalTool::ALL.len())
            .map_err(|_| ToolRegistryError::MemoryUnavailable)?;
        for tool in VerticalTool::ALL {
            contracts.push(ToolContract::compile(tool)?);
        }
        Ok(Self {
            contracts: contracts.into(),
        })
    }

    /// Validates a materialized child, retaining batch 1.0 source-read semantics.
    pub(crate) fn validate(
        &self,
        tool: VerticalTool,
        arguments: &Map<String, Value>,
        profile: ExposureProfile,
    ) -> Result<(), MaterializedInputError> {
        let contract = self
            .contracts
            .iter()
            .find(|contract| contract.tool == tool)
            .ok_or(MaterializedInputError::Invalid {
                instance_path: None,
            })?;
        validate_contract_input(
            contract,
            if tool == VerticalTool::SourceRead {
                ContractSelection::PreLabel
            } else {
                ContractSelection::Current
            },
            &Value::Object(arguments.clone()),
            profile,
        )
        .map(|_| ())
    }
}

#[derive(Debug)]
pub(crate) enum MaterializedInputError {
    /// The request failed strict input validation.
    Invalid {
        /// Exact failing instance path when JSON Schema identified one.
        instance_path: Option<String>,
    },
    /// Validation produced a more precise checked domain error.
    Public(Box<PublicError>),
}

fn validate_contract_input(
    contract: &ToolContract,
    selection: ContractSelection,
    arguments: &Value,
    profile: ExposureProfile,
) -> Result<TypedInput, MaterializedInputError> {
    if !tool_argument_bytes_are_valid(contract.tool, arguments)
        || !tool_specific_input_limits_are_valid(contract.tool, arguments)
    {
        return Err(classify_schema_error(contract.tool, arguments).map_or(
            MaterializedInputError::Invalid {
                instance_path: None,
            },
            |error| MaterializedInputError::Public(Box::new(error)),
        ));
    }
    if let Err(validation_error) = contract.input_validator(selection).validate(arguments) {
        return Err(classify_schema_error(contract.tool, arguments).map_or_else(
            || MaterializedInputError::Invalid {
                instance_path: schema_error_instance_path(&validation_error),
            },
            |error| MaterializedInputError::Public(Box::new(error)),
        ));
    }
    let decoded = if contract.tool == VerticalTool::SourceRead
        && matches!(
            selection,
            ContractSelection::Current | ContractSelection::PreRecovery
        ) {
        SourceReadInputV1_3::deserialize(arguments)
            .map(TypedInput::SourceReadCurrent)
            .map_err(|_| ())
    } else {
        decode_typed_input(contract.tool, arguments)
    };
    let typed_input = decoded.map_err(|()| {
        classify_typed_decode_error(contract.tool, arguments).map_or(
            MaterializedInputError::Invalid {
                instance_path: None,
            },
            |error| MaterializedInputError::Public(Box::new(error)),
        )
    })?;
    let invariant_error = (!typed_input_invariants_are_valid(contract.tool, &typed_input, profile))
        .then(|| {
            classify_typed_invariant_error(contract.tool, &typed_input, profile).map_or(
                MaterializedInputError::Invalid {
                    instance_path: None,
                },
                |error| MaterializedInputError::Public(Box::new(error)),
            )
        });
    let binding_policy = if contract.tool == VerticalTool::QueryBatch {
        // The batch planner compiles typed bindings before child-specific
        // capability preflight and validates their materialized values again
        // before dispatch.
        CapabilityBindingPolicy::RejectUnprovenRestrictedBindings
    } else {
        CapabilityBindingPolicy::Materialized
    };
    let capability_error =
        validate_capability_input(contract.tool, arguments, binding_policy).err();

    // Typed decoding and malformed invariants retain precedence. When both
    // admission layers select the same domain code, the registry error is more
    // actionable because it identifies the exact restricted input leaf.
    if let Some(error) = capability_error.as_ref()
        && invariant_error.as_ref().is_none_or(|invariant| {
            matches!(
                invariant,
                MaterializedInputError::Public(public) if public.code() == error.code()
            )
        })
    {
        return Err(materialized_capability_error(error));
    }
    if let Some(error) = invariant_error {
        return Err(error);
    }
    if let Some(error) = capability_error.as_ref() {
        return Err(materialized_capability_error(error));
    }
    Ok(typed_input)
}

fn materialized_capability_error(error: &CapabilityAdmissionError) -> MaterializedInputError {
    let public_error = error
        .to_public_error(None)
        .expect("generated capability paths satisfy public diagnostic bounds");
    MaterializedInputError::Public(Box::new(public_error))
}

fn schema_error_instance_path(error: &jsonschema::ValidationError) -> Option<String> {
    (!error.instance_path().is_empty()).then(|| error.instance_path().to_owned())
}

impl ToolContract {
    fn compile(tool: VerticalTool) -> Result<Self, ToolRegistryError> {
        let catalog_tool = catalog_tool(tool);
        let input_schema =
            parse_object_schema(tool, "input", tool.input_schema_json()).map_err(|source| {
                ToolRegistryError::ParseSchema {
                    tool,
                    direction: "input",
                    source,
                }
            })?;
        let output_schema = parse_object_schema(tool, "output", tool.output_schema_json())
            .map_err(|source| ToolRegistryError::ParseSchema {
                tool,
                direction: "output",
                source,
            })?;
        let pre_activity_output_validator =
            tool.pre_activity_output_schema_json()
                .map(|schema| {
                    let schema = parse_object_schema(tool, "pre-activity output", schema).map_err(
                        |source| ToolRegistryError::ParseSchema {
                            tool,
                            direction: "pre-activity output",
                            source,
                        },
                    )?;
                    jsonschema::draft202012::new(&Value::Object(schema)).map_err(|source| {
                        ToolRegistryError::CompileSchema {
                            tool,
                            direction: "pre-activity output",
                            detail: source.to_string(),
                        }
                    })
                })
                .transpose()?;
        let input_validator = jsonschema::draft202012::new(&Value::Object(input_schema.clone()))
            .map_err(|source| ToolRegistryError::CompileSchema {
                tool,
                direction: "input",
                detail: source.to_string(),
            })?;
        let pre_recovery_input_validator =
            tool.pre_recovery_input_schema_json()
                .map(|schema| {
                    let schema = parse_object_schema(tool, "pre-recovery input", schema).map_err(
                        |source| ToolRegistryError::ParseSchema {
                            tool,
                            direction: "pre-recovery input",
                            source,
                        },
                    )?;
                    jsonschema::draft202012::new(&Value::Object(schema)).map_err(|source| {
                        ToolRegistryError::CompileSchema {
                            tool,
                            direction: "pre-recovery input",
                            detail: source.to_string(),
                        }
                    })
                })
                .transpose()?;
        let pre_label_input_validator = tool
            .pre_label_input_schema_json()
            .map(|schema| {
                let schema =
                    parse_object_schema(tool, "pre-label input", schema).map_err(|source| {
                        ToolRegistryError::ParseSchema {
                            tool,
                            direction: "pre-label input",
                            source,
                        }
                    })?;
                jsonschema::draft202012::new(&Value::Object(schema)).map_err(|source| {
                    ToolRegistryError::CompileSchema {
                        tool,
                        direction: "pre-label input",
                        detail: source.to_string(),
                    }
                })
            })
            .transpose()?;
        let recent_input_validator = tool
            .recent_input_schema_json()
            .map(|schema| {
                let schema =
                    parse_object_schema(tool, "recent input", schema).map_err(|source| {
                        ToolRegistryError::ParseSchema {
                            tool,
                            direction: "recent input",
                            source,
                        }
                    })?;
                jsonschema::draft202012::new(&Value::Object(schema)).map_err(|source| {
                    ToolRegistryError::CompileSchema {
                        tool,
                        direction: "recent input",
                        detail: source.to_string(),
                    }
                })
            })
            .transpose()?;
        let previous_input_validator = tool
            .previous_input_schema_json()
            .map(|schema| {
                let schema =
                    parse_object_schema(tool, "previous input", schema).map_err(|source| {
                        ToolRegistryError::ParseSchema {
                            tool,
                            direction: "previous input",
                            source,
                        }
                    })?;
                jsonschema::draft202012::new(&Value::Object(schema)).map_err(|source| {
                    ToolRegistryError::CompileSchema {
                        tool,
                        direction: "previous input",
                        detail: source.to_string(),
                    }
                })
            })
            .transpose()?;
        let legacy_input_validator = tool
            .legacy_input_schema_json()
            .map(|schema| {
                let schema =
                    parse_object_schema(tool, "legacy input", schema).map_err(|source| {
                        ToolRegistryError::ParseSchema {
                            tool,
                            direction: "legacy input",
                            source,
                        }
                    })?;
                jsonschema::draft202012::new(&Value::Object(schema)).map_err(|source| {
                    ToolRegistryError::CompileSchema {
                        tool,
                        direction: "legacy input",
                        detail: source.to_string(),
                    }
                })
            })
            .transpose()?;
        let second_legacy_input_validator =
            tool.second_legacy_input_schema_json()
                .map(|schema| {
                    let schema = parse_object_schema(tool, "second legacy input", schema).map_err(
                        |source| ToolRegistryError::ParseSchema {
                            tool,
                            direction: "second legacy input",
                            source,
                        },
                    )?;
                    jsonschema::draft202012::new(&Value::Object(schema)).map_err(|source| {
                        ToolRegistryError::CompileSchema {
                            tool,
                            direction: "second legacy input",
                            detail: source.to_string(),
                        }
                    })
                })
                .transpose()?;
        let third_legacy_input_validator =
            tool.third_legacy_input_schema_json()
                .map(|schema| {
                    let schema = parse_object_schema(tool, "third legacy input", schema).map_err(
                        |source| ToolRegistryError::ParseSchema {
                            tool,
                            direction: "third legacy input",
                            source,
                        },
                    )?;
                    jsonschema::draft202012::new(&Value::Object(schema)).map_err(|source| {
                        ToolRegistryError::CompileSchema {
                            tool,
                            direction: "third legacy input",
                            detail: source.to_string(),
                        }
                    })
                })
                .transpose()?;
        let fourth_legacy_input_validator =
            tool.fourth_legacy_input_schema_json()
                .map(|schema| {
                    let schema = parse_object_schema(tool, "fourth legacy input", schema).map_err(
                        |source| ToolRegistryError::ParseSchema {
                            tool,
                            direction: "fourth legacy input",
                            source,
                        },
                    )?;
                    jsonschema::draft202012::new(&Value::Object(schema)).map_err(|source| {
                        ToolRegistryError::CompileSchema {
                            tool,
                            direction: "fourth legacy input",
                            detail: source.to_string(),
                        }
                    })
                })
                .transpose()?;
        let fifth_legacy_input_validator =
            tool.fifth_legacy_input_schema_json()
                .map(|schema| {
                    let schema = parse_object_schema(tool, "fifth legacy input", schema).map_err(
                        |source| ToolRegistryError::ParseSchema {
                            tool,
                            direction: "fifth legacy input",
                            source,
                        },
                    )?;
                    jsonschema::draft202012::new(&Value::Object(schema)).map_err(|source| {
                        ToolRegistryError::CompileSchema {
                            tool,
                            direction: "fifth legacy input",
                            detail: source.to_string(),
                        }
                    })
                })
                .transpose()?;
        let initial_input_validator = tool
            .initial_input_schema_json()
            .map(|schema| {
                let schema =
                    parse_object_schema(tool, "initial input", schema).map_err(|source| {
                        ToolRegistryError::ParseSchema {
                            tool,
                            direction: "initial input",
                            source,
                        }
                    })?;
                jsonschema::draft202012::new(&Value::Object(schema)).map_err(|source| {
                    ToolRegistryError::CompileSchema {
                        tool,
                        direction: "initial input",
                        detail: source.to_string(),
                    }
                })
            })
            .transpose()?;
        let output_validator = jsonschema::draft202012::new(&Value::Object(output_schema.clone()))
            .map_err(|source| ToolRegistryError::CompileSchema {
                tool,
                direction: "output",
                detail: source.to_string(),
            })?;
        let pre_recovery_output_validator =
            tool.pre_recovery_output_schema_json()
                .map(|schema| {
                    let schema = parse_object_schema(tool, "pre-recovery output", schema).map_err(
                        |source| ToolRegistryError::ParseSchema {
                            tool,
                            direction: "pre-recovery output",
                            source,
                        },
                    )?;
                    jsonschema::draft202012::new(&Value::Object(schema)).map_err(|source| {
                        ToolRegistryError::CompileSchema {
                            tool,
                            direction: "pre-recovery output",
                            detail: source.to_string(),
                        }
                    })
                })
                .transpose()?;
        let pre_label_output_validator =
            tool.pre_label_output_schema_json()
                .map(|schema| {
                    let schema = parse_object_schema(tool, "pre-label output", schema).map_err(
                        |source| ToolRegistryError::ParseSchema {
                            tool,
                            direction: "pre-label output",
                            source,
                        },
                    )?;
                    jsonschema::draft202012::new(&Value::Object(schema)).map_err(|source| {
                        ToolRegistryError::CompileSchema {
                            tool,
                            direction: "pre-label output",
                            detail: source.to_string(),
                        }
                    })
                })
                .transpose()?;
        let recent_output_validator = tool
            .recent_output_schema_json()
            .map(|schema| {
                let schema =
                    parse_object_schema(tool, "recent output", schema).map_err(|source| {
                        ToolRegistryError::ParseSchema {
                            tool,
                            direction: "recent output",
                            source,
                        }
                    })?;
                jsonschema::draft202012::new(&Value::Object(schema)).map_err(|source| {
                    ToolRegistryError::CompileSchema {
                        tool,
                        direction: "recent output",
                        detail: source.to_string(),
                    }
                })
            })
            .transpose()?;
        let previous_output_validator = tool
            .previous_output_schema_json()
            .map(|schema| {
                let schema =
                    parse_object_schema(tool, "previous output", schema).map_err(|source| {
                        ToolRegistryError::ParseSchema {
                            tool,
                            direction: "previous output",
                            source,
                        }
                    })?;
                jsonschema::draft202012::new(&Value::Object(schema)).map_err(|source| {
                    ToolRegistryError::CompileSchema {
                        tool,
                        direction: "previous output",
                        detail: source.to_string(),
                    }
                })
            })
            .transpose()?;
        let legacy_output_validator = tool
            .legacy_output_schema_json()
            .map(|schema| {
                let schema =
                    parse_object_schema(tool, "legacy output", schema).map_err(|source| {
                        ToolRegistryError::ParseSchema {
                            tool,
                            direction: "legacy output",
                            source,
                        }
                    })?;
                jsonschema::draft202012::new(&Value::Object(schema)).map_err(|source| {
                    ToolRegistryError::CompileSchema {
                        tool,
                        direction: "legacy output",
                        detail: source.to_string(),
                    }
                })
            })
            .transpose()?;
        let second_legacy_output_validator =
            tool.second_legacy_output_schema_json()
                .map(|schema| {
                    let schema = parse_object_schema(tool, "second legacy output", schema)
                        .map_err(|source| ToolRegistryError::ParseSchema {
                            tool,
                            direction: "second legacy output",
                            source,
                        })?;
                    jsonschema::draft202012::new(&Value::Object(schema)).map_err(|source| {
                        ToolRegistryError::CompileSchema {
                            tool,
                            direction: "second legacy output",
                            detail: source.to_string(),
                        }
                    })
                })
                .transpose()?;
        let third_legacy_output_validator =
            tool.third_legacy_output_schema_json()
                .map(|schema| {
                    let schema = parse_object_schema(tool, "third legacy output", schema).map_err(
                        |source| ToolRegistryError::ParseSchema {
                            tool,
                            direction: "third legacy output",
                            source,
                        },
                    )?;
                    jsonschema::draft202012::new(&Value::Object(schema)).map_err(|source| {
                        ToolRegistryError::CompileSchema {
                            tool,
                            direction: "third legacy output",
                            detail: source.to_string(),
                        }
                    })
                })
                .transpose()?;
        let fourth_legacy_output_validator =
            tool.fourth_legacy_output_schema_json()
                .map(|schema| {
                    let schema = parse_object_schema(tool, "fourth legacy output", schema)
                        .map_err(|source| ToolRegistryError::ParseSchema {
                            tool,
                            direction: "fourth legacy output",
                            source,
                        })?;
                    jsonschema::draft202012::new(&Value::Object(schema)).map_err(|source| {
                        ToolRegistryError::CompileSchema {
                            tool,
                            direction: "fourth legacy output",
                            detail: source.to_string(),
                        }
                    })
                })
                .transpose()?;
        let fifth_legacy_output_validator =
            tool.fifth_legacy_output_schema_json()
                .map(|schema| {
                    let schema = parse_object_schema(tool, "fifth legacy output", schema).map_err(
                        |source| ToolRegistryError::ParseSchema {
                            tool,
                            direction: "fifth legacy output",
                            source,
                        },
                    )?;
                    jsonschema::draft202012::new(&Value::Object(schema)).map_err(|source| {
                        ToolRegistryError::CompileSchema {
                            tool,
                            direction: "fifth legacy output",
                            detail: source.to_string(),
                        }
                    })
                })
                .transpose()?;
        let initial_output_validator = tool
            .initial_output_schema_json()
            .map(|schema| {
                let schema =
                    parse_object_schema(tool, "initial output", schema).map_err(|source| {
                        ToolRegistryError::ParseSchema {
                            tool,
                            direction: "initial output",
                            source,
                        }
                    })?;
                jsonschema::draft202012::new(&Value::Object(schema)).map_err(|source| {
                    ToolRegistryError::CompileSchema {
                        tool,
                        direction: "initial output",
                        detail: source.to_string(),
                    }
                })
            })
            .transpose()?;
        Ok(Self {
            tool,
            definition: ToolDefinition {
                name: catalog_tool.name(),
                title: catalog_tool.title(),
                description: catalog_tool.description(),
                input_schema,
                output_schema,
                annotations: ToolAnnotations {
                    read_only_hint: catalog_tool.read_only(),
                    destructive_hint: catalog_tool.destructive(),
                    idempotent_hint: catalog_tool.idempotent(),
                    open_world_hint: false,
                },
                execution: ToolExecution {
                    task_support: "forbidden",
                },
                metadata: tool_metadata(catalog_tool),
            },
            input_validator,
            pre_label_input_validator,
            recent_input_validator,
            previous_input_validator,
            legacy_input_validator,
            second_legacy_input_validator,
            third_legacy_input_validator,
            fourth_legacy_input_validator,
            fifth_legacy_input_validator,
            initial_input_validator,
            output_validator,
            pre_recovery_input_validator,
            pre_recovery_output_validator,
            pre_activity_output_validator,
            pre_label_output_validator,
            recent_output_validator,
            previous_output_validator,
            legacy_output_validator,
            second_legacy_output_validator,
            third_legacy_output_validator,
            fourth_legacy_output_validator,
            fifth_legacy_output_validator,
            initial_output_validator,
        })
    }

    fn output_validator(&self, selection: ContractSelection) -> &Validator {
        match selection {
            ContractSelection::Current => &self.output_validator,
            ContractSelection::PreRecovery => self
                .pre_recovery_output_validator
                .as_ref()
                .expect("pre-recovery selection requires a compiled schema"),
            ContractSelection::PreActivity => self
                .pre_activity_output_validator
                .as_ref()
                .expect("pre-activity selection requires a compiled schema"),
            ContractSelection::PreLabel => self
                .pre_label_output_validator
                .as_ref()
                .expect("pre-label selection requires a compiled schema"),
            ContractSelection::Recent => self
                .recent_output_validator
                .as_ref()
                .expect("recent selection requires a compiled schema"),
            ContractSelection::Previous => self
                .previous_output_validator
                .as_ref()
                .expect("previous selection requires a compiled schema"),
            ContractSelection::Legacy => self
                .legacy_output_validator
                .as_ref()
                .expect("legacy selection requires a compiled schema"),
            ContractSelection::SecondLegacy => self
                .second_legacy_output_validator
                .as_ref()
                .expect("second legacy selection requires a compiled schema"),
            ContractSelection::ThirdLegacy => self
                .third_legacy_output_validator
                .as_ref()
                .expect("third legacy selection requires a compiled schema"),
            ContractSelection::FourthLegacy => self
                .fourth_legacy_output_validator
                .as_ref()
                .expect("fourth legacy selection requires a compiled schema"),
            ContractSelection::FifthLegacy => self
                .fifth_legacy_output_validator
                .as_ref()
                .expect("fifth legacy selection requires a compiled schema"),
            ContractSelection::Initial => self
                .initial_output_validator
                .as_ref()
                .expect("initial selection requires a compiled schema"),
        }
    }

    fn input_validator(&self, selection: ContractSelection) -> &Validator {
        match selection {
            ContractSelection::Current => &self.input_validator,
            ContractSelection::PreRecovery => self
                .pre_recovery_input_validator
                .as_ref()
                .expect("pre-recovery selection requires a compiled schema"),
            ContractSelection::PreActivity => &self.input_validator,
            ContractSelection::PreLabel => self
                .pre_label_input_validator
                .as_ref()
                .expect("pre-label selection requires a compiled schema"),
            ContractSelection::Recent => self
                .recent_input_validator
                .as_ref()
                .expect("recent selection requires a compiled schema"),
            ContractSelection::Previous => self
                .previous_input_validator
                .as_ref()
                .unwrap_or(&self.input_validator),
            ContractSelection::Legacy => self
                .legacy_input_validator
                .as_ref()
                .or(self.previous_input_validator.as_ref())
                .unwrap_or(&self.input_validator),
            ContractSelection::SecondLegacy => self
                .second_legacy_input_validator
                .as_ref()
                .or(self.legacy_input_validator.as_ref())
                .or(self.previous_input_validator.as_ref())
                .unwrap_or(&self.input_validator),
            ContractSelection::ThirdLegacy => self
                .third_legacy_input_validator
                .as_ref()
                .or(self.second_legacy_input_validator.as_ref())
                .or(self.legacy_input_validator.as_ref())
                .or(self.previous_input_validator.as_ref())
                .unwrap_or(&self.input_validator),
            ContractSelection::FourthLegacy => self
                .fourth_legacy_input_validator
                .as_ref()
                .or(self.third_legacy_input_validator.as_ref())
                .or(self.second_legacy_input_validator.as_ref())
                .or(self.legacy_input_validator.as_ref())
                .or(self.previous_input_validator.as_ref())
                .unwrap_or(&self.input_validator),
            ContractSelection::FifthLegacy => self
                .fifth_legacy_input_validator
                .as_ref()
                .or(self.fourth_legacy_input_validator.as_ref())
                .or(self.third_legacy_input_validator.as_ref())
                .or(self.second_legacy_input_validator.as_ref())
                .or(self.legacy_input_validator.as_ref())
                .or(self.previous_input_validator.as_ref())
                .unwrap_or(&self.input_validator),
            ContractSelection::Initial => self
                .initial_input_validator
                .as_ref()
                .or(self.fifth_legacy_input_validator.as_ref())
                .or(self.fourth_legacy_input_validator.as_ref())
                .or(self.third_legacy_input_validator.as_ref())
                .or(self.second_legacy_input_validator.as_ref())
                .or(self.legacy_input_validator.as_ref())
                .or(self.previous_input_validator.as_ref())
                .unwrap_or(&self.input_validator),
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ToolDefinition {
    name: &'static str,
    title: &'static str,
    description: &'static str,
    input_schema: Map<String, Value>,
    output_schema: Map<String, Value>,
    annotations: ToolAnnotations,
    execution: ToolExecution,
    #[serde(rename = "_meta")]
    metadata: Map<String, Value>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ToolAnnotations {
    read_only_hint: bool,
    destructive_hint: bool,
    idempotent_hint: bool,
    open_world_hint: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ToolExecution {
    task_support: &'static str,
}

fn catalog_tool(tool: VerticalTool) -> McpTool {
    McpTool::ALL
        .iter()
        .copied()
        .find(|candidate| candidate.name() == tool.name())
        .expect("every vertical tool has a catalog entry")
}

fn tool_metadata(tool: McpTool) -> Map<String, Value> {
    let mut metadata = Map::new();
    metadata.insert(
        DISCOVERY_METADATA_KEY.to_owned(),
        serde_json::to_value(discovery_metadata(tool))
            .expect("built-in capability metadata serializes"),
    );
    metadata
}

fn parse_object_schema(
    _tool: VerticalTool,
    _direction: &'static str,
    schema: &'static str,
) -> Result<Map<String, Value>, serde_json::Error> {
    serde_json::from_str(schema)
}

enum TypedInput {
    Other,
    RepoList(RepoListInput),
    SourceRead(SourceReadInput),
    SourceReadCurrent(SourceReadInputV1_3),
    SourceFind(SourceFindInput),
    CodeOccurrences(CodeOccurrencesInput),
    SourceEditorConfig(SourceEditorConfigInput),
    ContextPack(ContextPackInput),
    QueryAdvanced(QueryAdvancedInput),
    QueryBatch(QueryBatchInput),
}

fn decode_typed_input(tool: VerticalTool, input: &Value) -> Result<TypedInput, ()> {
    // JSON Schema cannot express cross-field range invariants. Reapplying the
    // Rust wire contract keeps malformed SourceRefs behind the MCP boundary.
    match tool {
        VerticalTool::RepoIndex => RepoIndexInput::deserialize(input)
            .map(|_| TypedInput::Other)
            .map_err(|_| ()),
        VerticalTool::RepoList => RepoListInput::deserialize(input)
            .map(TypedInput::RepoList)
            .map_err(|_| ()),
        VerticalTool::RepoStatus
        | VerticalTool::SymbolRelationships
        | VerticalTool::FlowTrace
        | VerticalTool::ChangeImpact
        | VerticalTool::TestsSelect
        | VerticalTool::ArchitectureOverview
        | VerticalTool::ArchitectureCycles
        | VerticalTool::CodeDead
        | VerticalTool::HistoryCompare
        | VerticalTool::PlanChange => Ok(TypedInput::Other),
        VerticalTool::ContextPack => ContextPackInput::deserialize(input)
            .map(TypedInput::ContextPack)
            .map_err(|_| ()),
        VerticalTool::QueryAdvanced => QueryAdvancedInput::deserialize(input)
            .map(TypedInput::QueryAdvanced)
            .map_err(|_| ()),
        VerticalTool::QueryBatch => QueryBatchInput::deserialize(input)
            .map(TypedInput::QueryBatch)
            .map_err(|_| ()),
        VerticalTool::OperationStatus => OperationStatusInput::deserialize(input)
            .map(|_| TypedInput::Other)
            .map_err(|_| ()),
        VerticalTool::CodeLocate => CodeLocateInput::deserialize(input)
            .map(|_| TypedInput::Other)
            .map_err(|_| ()),
        VerticalTool::SymbolExplain => SymbolExplainInput::deserialize(input)
            .map(|_| TypedInput::Other)
            .map_err(|_| ()),
        VerticalTool::SourceRead => SourceReadInput::deserialize(input)
            .map(TypedInput::SourceRead)
            .map_err(|_| ()),
        VerticalTool::SourceFind => SourceFindInput::deserialize(input)
            .map(TypedInput::SourceFind)
            .map_err(|_| ()),
        VerticalTool::CodeOccurrences => CodeOccurrencesInput::deserialize(input)
            .map(TypedInput::CodeOccurrences)
            .map_err(|_| ()),
        VerticalTool::SourceEditorConfig => SourceEditorConfigInput::deserialize(input)
            .map(TypedInput::SourceEditorConfig)
            .map_err(|_| ()),
    }
}

/// Enforces the cross-field invariants JSON Schema cannot express for the
/// intent tools that carry a typed wire contract.
///
/// These checks run on the public path before execution so malformed batch
/// plans, advanced queries, and context packs are rejected with a checked
/// argument error instead of reaching an executor.
fn typed_input_invariants_are_valid(
    tool: VerticalTool,
    input: &TypedInput,
    profile: ExposureProfile,
) -> bool {
    match (tool, input) {
        (VerticalTool::CodeOccurrences, TypedInput::CodeOccurrences(input)) => input.is_valid(),
        (VerticalTool::SourceEditorConfig, TypedInput::SourceEditorConfig(input)) => {
            input.is_valid()
        }
        (VerticalTool::RepoList, TypedInput::RepoList(input)) => input
            .cursor
            .as_ref()
            .is_none_or(|cursor| AuthenticatedCursor::from_wire(cursor.as_str()).is_ok()),
        (VerticalTool::ContextPack, TypedInput::ContextPack(input)) => {
            context_pack_invariants_are_valid(input)
        }
        (VerticalTool::QueryAdvanced, TypedInput::QueryAdvanced(input)) => {
            advanced_invariants_are_valid(input)
        }
        (VerticalTool::QueryBatch, TypedInput::QueryBatch(input)) => {
            batch_invariants_are_valid(input, profile)
        }
        _ => true,
    }
}

fn classify_schema_error(tool: VerticalTool, input: &Value) -> Option<PublicError> {
    if repo_list_cursor_is_invalid(tool, input) {
        return Some(mapped_public_error(MappedDomainFailure::invalid_cursor()));
    }
    if tool == VerticalTool::QueryAdvanced
        && input
            .get("query")
            .is_some_and(query_contains_forbidden_operator)
    {
        return Some(mapped_public_error(
            MappedDomainFailure::operator_forbidden("query"),
        ));
    }
    None
}

fn classify_typed_decode_error(tool: VerticalTool, input: &Value) -> Option<PublicError> {
    repo_list_cursor_is_invalid(tool, input)
        .then(|| mapped_public_error(MappedDomainFailure::invalid_cursor()))
}

fn repo_list_cursor_is_invalid(tool: VerticalTool, input: &Value) -> bool {
    if tool != VerticalTool::RepoList {
        return false;
    }
    let Some(cursor) = input.get("cursor") else {
        return false;
    };
    cursor
        .as_str()
        .is_none_or(|cursor| ContinuationCursor::parse(cursor).is_err())
}

fn query_contains_forbidden_operator(value: &Value) -> bool {
    match value {
        Value::Object(object) => {
            if let Some(Value::String(operator)) = object.get("op")
                && !matches!(
                    operator.as_str(),
                    "scan"
                        | "filter"
                        | "project"
                        | "join"
                        | "aggregate"
                        | "traverse"
                        | "sort"
                        | "limit"
                )
            {
                return true;
            }
            object.values().any(query_contains_forbidden_operator)
        }
        Value::Array(values) => values.iter().any(query_contains_forbidden_operator),
        _ => false,
    }
}

fn classify_typed_invariant_error(
    tool: VerticalTool,
    input: &TypedInput,
    profile: ExposureProfile,
) -> Option<PublicError> {
    match (tool, input) {
        (VerticalTool::RepoList, TypedInput::RepoList(_)) => {
            Some(mapped_public_error(MappedDomainFailure::invalid_cursor()))
        }
        (VerticalTool::QueryAdvanced, TypedInput::QueryAdvanced(input)) => {
            advanced_invariant_error(input)
        }
        (VerticalTool::QueryBatch, TypedInput::QueryBatch(input)) => {
            batch_invariant_error(input, profile)
        }
        _ => None,
    }
}

/// A context pack must anchor to at least one non-empty seed kind.
fn context_pack_invariants_are_valid(input: &ContextPackInput) -> bool {
    let seeds = &input.seeds;
    seeds
        .symbols
        .as_ref()
        .is_some_and(|values| !values.is_empty())
        || seeds
            .paths
            .as_ref()
            .is_some_and(|values| !values.is_empty())
        || seeds
            .routes
            .as_ref()
            .is_some_and(|values| !values.is_empty())
        || seeds
            .tests
            .as_ref()
            .is_some_and(|values| !values.is_empty())
        || seeds.located.is_some()
        || seeds.change.is_some()
        || seeds.plan.is_some()
}

/// Validates the safe query AST: bounded depth, allow-listed operators, static
/// cost within the hard ceiling, and within any client-supplied cost limit.
fn advanced_invariants_are_valid(input: &QueryAdvancedInput) -> bool {
    advanced_invariant_error(input).is_none()
}

fn advanced_invariant_error(input: &QueryAdvancedInput) -> Option<PublicError> {
    let query = match bind_query_parameters(&input.query, input.parameters.as_ref()) {
        Ok(query) => query,
        Err(error) => return Some(mapped_public_error(error.into())),
    };
    let max_rows = usize::from(input.max_results.unwrap_or(100));
    let plan = match AdvancedQueryPlan::from_ast(&query, max_rows, MAX_ADVANCED_TRAVERSAL, None) {
        Ok(plan) => plan,
        Err(error) => return Some(mapped_public_error(error.into())),
    };
    input
        .cost_limit
        .is_some_and(|limit| plan.estimated_cost > limit)
        .then(|| mapped_public_error(MappedDomainFailure::cost_limit("cost_limit")))
}

/// Validates the public batch invariants: unique operation ids, an acyclic
/// dependency graph of bounded depth, the closed allowlist intersected with the
/// active exposure profile, and bindings that only reference declared
/// dependencies.
fn batch_invariants_are_valid(input: &QueryBatchInput, profile: ExposureProfile) -> bool {
    batch_invariant_error(input, profile).is_none()
}

fn batch_invariant_error(input: &QueryBatchInput, profile: ExposureProfile) -> Option<PublicError> {
    let operations = &input.operations;

    let mut ids: Vec<&str> = operations.iter().map(|op| op.id.as_str()).collect();
    ids.sort_unstable();
    if ids.windows(2).any(|pair| pair[0] == pair[1]) {
        return Some(mapped_public_error(MappedDomainFailure::invalid_argument(
            "operations",
        )));
    }

    let tools: Vec<McpTool> = operations
        .iter()
        .map(|op| mcp_tool_for_batch(op.tool))
        .collect();
    for tool in &tools {
        if !is_batch_allowed(*tool) {
            return Some(mapped_public_error(
                MappedDomainFailure::operator_forbidden("operations"),
            ));
        }
        if !is_batch_allowed_under_profile(*tool, profile) {
            return Some(mapped_public_error(
                MappedDomainFailure::unsupported_capability("operations"),
            ));
        }
    }

    let mut dependencies: Vec<Vec<usize>> = Vec::with_capacity(operations.len());
    for operation in operations {
        let mut resolved = Vec::new();
        if let Some(declared) = &operation.depends_on {
            for name in declared {
                let Some(index) = operations.iter().position(|other| other.id == *name) else {
                    return Some(mapped_public_error(MappedDomainFailure::invalid_argument(
                        "depends_on",
                    )));
                };
                resolved.push(index);
            }
        }
        dependencies.push(resolved);
    }

    if let Err(error) = BatchPlan::validate(&tools, &dependencies) {
        return Some(mapped_public_error(error.into()));
    }

    for (index, operation) in operations.iter().enumerate() {
        if !bindings_reference_declared_dependencies(
            &operation.arguments,
            &dependencies[index],
            operations,
        ) {
            return Some(mapped_public_error(MappedDomainFailure::binding_invalid()));
        }
    }

    None
}

fn mapped_public_error(failure: MappedDomainFailure) -> PublicError {
    public_error(failure).expect("authoritative domain error mapping satisfies public bounds")
}

/// Checks that every `$from` binding leaf names a declared dependency of its
/// operation. Wildcards and references to undeclared operations are rejected.
fn bindings_reference_declared_dependencies(
    arguments: &Map<String, Value>,
    declared: &[usize],
    operations: &[BatchOperation],
) -> bool {
    let declared_ids: Vec<&str> = declared
        .iter()
        .map(|&index| operations[index].id.as_str())
        .collect();
    let mut stack: Vec<&Value> = arguments.values().collect();
    while let Some(value) = stack.pop() {
        match value {
            Value::Object(map) => {
                if let Some(from) = map.get("$from") {
                    if !from
                        .as_str()
                        .is_some_and(|name| declared_ids.contains(&name))
                    {
                        return false;
                    }
                } else {
                    stack.extend(map.values());
                }
            }
            Value::Array(items) => stack.extend(items),
            _ => {}
        }
    }
    true
}

/// Reports whether a tool name is exposed by the given profile.
///
/// Profile filtering applies only to discovery and invocation authorization.
/// It never changes tool semantics, limits, trust, or permission policy.
fn profile_exposes_tool(profile: ExposureProfile, tool_name: &str) -> bool {
    profile.tools().iter().any(|tool| tool.name() == tool_name)
}

/// Indexes the precomputed discovery payloads by profile privilege rank.
///
/// The order matches [`ExposureProfile::ALL`], so the payload built for each
/// profile lines up with its rank.
const fn profile_index(profile: ExposureProfile) -> usize {
    match profile {
        ExposureProfile::Scout => 0,
        ExposureProfile::Analysis => 1,
        ExposureProfile::Developer => 2,
    }
}

fn tool_argument_bytes_are_valid(tool: VerticalTool, input: &Value) -> bool {
    let maximum = match tool {
        VerticalTool::RepoIndex => MAX_REPO_INDEX_ARGUMENT_BYTES,
        VerticalTool::OperationStatus => MAX_OPERATION_STATUS_ARGUMENT_BYTES,
        VerticalTool::CodeLocate => MAX_CODE_LOCATE_ARGUMENT_BYTES,
        VerticalTool::SymbolExplain => MAX_SYMBOL_EXPLAIN_ARGUMENT_BYTES,
        VerticalTool::SourceRead => MAX_SOURCE_READ_ARGUMENT_BYTES,
        VerticalTool::SourceFind => MAX_SOURCE_FIND_ARGUMENT_BYTES,
        _ => MAX_CODE_LOCATE_ARGUMENT_BYTES,
    };
    serialized_json_fits(input, maximum)
}

fn tool_specific_input_limits_are_valid(tool: VerticalTool, input: &Value) -> bool {
    // JSON Schema maxLength counts characters, while these public contracts
    // bound serialized UTF-8 bytes. The configuration patch is counted without
    // materializing a second attacker-controlled buffer.
    match tool {
        VerticalTool::RepoIndex => {
            input
                .get("root")
                .and_then(Value::as_str)
                .is_none_or(|root| root.len() <= MAX_REPOSITORY_ROOT_BYTES)
                && input
                    .get("configuration_patch")
                    .is_none_or(|patch| serialized_json_fits(patch, MAX_CONFIGURATION_PATCH_BYTES))
        }
        VerticalTool::CodeLocate => input
            .get("query")
            .and_then(Value::as_str)
            .is_some_and(|query| query.len() <= MAX_LOCATE_QUERY_BYTES),
        VerticalTool::SourceFind => {
            input
                .get("literal")
                .and_then(Value::as_str)
                .is_some_and(|literal| {
                    literal.len()
                        <= rootlight_mcp_contract::source_find::MAX_SOURCE_FIND_QUERY_BYTES
                })
        }
        VerticalTool::CodeOccurrences
        | VerticalTool::SourceEditorConfig
        | VerticalTool::RepoStatus
        | VerticalTool::RepoList
        | VerticalTool::OperationStatus
        | VerticalTool::SymbolExplain
        | VerticalTool::SourceRead
        | VerticalTool::SymbolRelationships
        | VerticalTool::FlowTrace
        | VerticalTool::ChangeImpact
        | VerticalTool::TestsSelect
        | VerticalTool::ArchitectureOverview
        | VerticalTool::ArchitectureCycles
        | VerticalTool::CodeDead
        | VerticalTool::HistoryCompare
        | VerticalTool::PlanChange
        | VerticalTool::ContextPack
        | VerticalTool::QueryAdvanced
        | VerticalTool::QueryBatch => true,
    }
}

fn serialized_json_fits<T>(value: &T, maximum: usize) -> bool
where
    T: Serialize + ?Sized,
{
    serialized_json_bytes(value, maximum).is_ok()
}

fn serialized_json_bytes<T>(value: &T, maximum: usize) -> Result<usize, ToolResultError>
where
    T: Serialize + ?Sized,
{
    let mut writer = ByteLimitWriter { remaining: maximum };
    serde_json::to_writer(&mut writer, value).map_err(|_| ToolResultError::Limit)?;
    Ok(maximum - writer.remaining)
}

#[derive(Clone, Copy)]
struct PublicationLimits {
    byte_budget: BudgetLimits,
    estimated_tokens: u64,
}

impl PublicationLimits {
    fn from_budget(byte_budget: BudgetLimits) -> Self {
        Self {
            byte_budget,
            estimated_tokens: byte_budget.maximums().tokens,
        }
    }
}

fn publication_limits(arguments: &Value, input: &TypedInput) -> Result<PublicationLimits, ()> {
    let requested = arguments
        .get("budget")
        .filter(|value| !value.is_null())
        .map(ResponseBudget::deserialize)
        .transpose()
        .map_err(|_| ())?;
    let byte_budget =
        BudgetLimits::server_ceiling().constrained_by_response_budget(requested.as_ref());
    let mut limits = PublicationLimits::from_budget(byte_budget);
    limits.estimated_tokens = match input {
        TypedInput::ContextPack(input) => byte_budget
            .maximums()
            .tokens
            .min(u64::from(input.token_budget)),
        TypedInput::QueryBatch(input) => {
            let admitted = rootlight_agent::batch::admitted_parent_budget(input.budget.as_ref());
            // Batch's admitted default bounds estimated tokens, not raw JSON bytes.
            // Its executor separately applies only caller-supplied conservative byte limits.
            byte_budget
                .constrained_by_response_budget(Some(&admitted))
                .maximums()
                .tokens
        }
        _ => byte_budget.maximums().tokens,
    };
    Ok(limits)
}

fn reconcile_published_usage(
    tool: VerticalTool,
    output: &mut Value,
    limits: PublicationLimits,
) -> Result<(), ToolResultError> {
    let Some(usage) = output.get("usage") else {
        return Ok(());
    };
    let old_tokens = usage
        .get("estimated_tokens")
        .and_then(Value::as_u64)
        .ok_or(ToolResultError::Serialize)?;
    usage
        .get("json_bytes")
        .and_then(Value::as_u64)
        .ok_or(ToolResultError::Serialize)?;
    let context_sections = if tool == VerticalTool::ContextPack {
        let accounting = output
            .pointer("/data/token_accounting")
            .ok_or(ToolResultError::Serialize)?;
        let sections = accounting
            .get("by_section")
            .and_then(Value::as_object)
            .ok_or(ToolResultError::Serialize)?;
        let mut total = 0_u64;
        let mut substantive = 0_u64;
        for (name, value) in sections {
            let tokens = value.as_u64().ok_or(ToolResultError::Serialize)?;
            total = total
                .checked_add(tokens)
                .ok_or(ToolResultError::Serialize)?;
            if name != "envelope" {
                substantive = substantive
                    .checked_add(tokens)
                    .ok_or(ToolResultError::Serialize)?;
            }
        }
        if accounting.get("estimated_total").and_then(Value::as_u64) != Some(old_tokens)
            || total != old_tokens
            || !sections.contains_key("envelope")
        {
            return Err(ToolResultError::Serialize);
        }
        Some(substantive)
    } else {
        None
    };
    // Version selection and retained projection happen after executor accounting.
    // Count the published representation without copying its bounded source body.
    let maximums = limits.byte_budget.maximums();
    let mut maximum_bytes = maximums.json_bytes;
    if tool != VerticalTool::ContextPack {
        maximum_bytes = maximum_bytes.min(maximums.tokens);
    }
    let maximum_bytes = usize::try_from(maximum_bytes)
        .unwrap_or(usize::MAX)
        .min(MAX_TOOL_STRUCTURED_BYTES);
    if let Ok(bytes) = serialized_json_bytes(output, maximum_bytes) {
        let tokens = rootlight_mcp_contract::accounting::estimate_tokens(bytes);
        let usage = output.get("usage").ok_or(ToolResultError::Serialize)?;
        if usage.get("json_bytes").and_then(Value::as_u64) == u64::try_from(bytes).ok()
            && usage.get("estimated_tokens").and_then(Value::as_u64) == Some(tokens)
        {
            return if tokens <= limits.estimated_tokens {
                Ok(())
            } else {
                Err(ToolResultError::Limit)
            };
        }
    }
    set_usage_counters(output, 0, 0)?;
    for _ in 0..8 {
        let bytes = serialized_json_bytes(output, maximum_bytes)?;
        let tokens = rootlight_mcp_contract::accounting::estimate_tokens(bytes);
        let bytes = u64::try_from(bytes).map_err(|_| ToolResultError::Serialize)?;
        let usage = output.get("usage").ok_or(ToolResultError::Serialize)?;
        let stable = usage.get("json_bytes").and_then(Value::as_u64) == Some(bytes)
            && usage.get("estimated_tokens").and_then(Value::as_u64) == Some(tokens)
            && context_sections.is_none_or(|_| {
                output
                    .pointer("/data/token_accounting/estimated_total")
                    .and_then(Value::as_u64)
                    == Some(tokens)
            });
        if stable {
            return if tokens <= limits.estimated_tokens {
                Ok(())
            } else {
                Err(ToolResultError::Limit)
            };
        }
        set_usage_counters(output, bytes, tokens)?;
        if let Some(substantive) = context_sections {
            let envelope = tokens
                .checked_sub(substantive)
                .ok_or(ToolResultError::Serialize)?;
            let accounting = output
                .pointer_mut("/data/token_accounting")
                .and_then(Value::as_object_mut)
                .ok_or(ToolResultError::Serialize)?;
            accounting.insert("estimated_total".into(), tokens.into());
            accounting
                .get_mut("by_section")
                .and_then(Value::as_object_mut)
                .ok_or(ToolResultError::Serialize)?
                .insert("envelope".into(), envelope.into());
        }
    }
    Err(ToolResultError::Serialize)
}

fn set_usage_counters(output: &mut Value, bytes: u64, tokens: u64) -> Result<(), ToolResultError> {
    let usage = output
        .get_mut("usage")
        .and_then(Value::as_object_mut)
        .ok_or(ToolResultError::Serialize)?;
    usage.insert("json_bytes".into(), bytes.into());
    usage.insert("estimated_tokens".into(), tokens.into());
    Ok(())
}

struct ByteLimitWriter {
    remaining: usize,
}

impl io::Write for ByteLimitWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > self.remaining {
            return Err(io::Error::other("serialized JSON exceeds its byte limit"));
        }
        self.remaining -= bytes.len();
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn typed_output_is_valid(tool: VerticalTool, input: &TypedInput, output: &Value) -> bool {
    // The Rust output types also reapply source-free PublicError invariants
    // that intentionally cannot be represented by generated JSON Schema.
    match tool {
        VerticalTool::SourceFind => source_find_output_is_valid(input, output),
        VerticalTool::CodeOccurrences => code_occurrences_output_is_valid(input, output),
        VerticalTool::SourceEditorConfig => source_editorconfig_output_is_valid(input, output),
        VerticalTool::RepoIndex => RepoIndexOutput::deserialize(output).is_ok(),
        VerticalTool::RepoStatus => RepoStatusOutput::deserialize(output).is_ok(),
        VerticalTool::RepoList | VerticalTool::FlowTrace | VerticalTool::QueryBatch => true,
        VerticalTool::QueryAdvanced => QueryAdvancedOutputV1_7::deserialize(output).is_ok(),
        VerticalTool::OperationStatus => OperationStatusOutput::deserialize(output).is_ok(),
        VerticalTool::CodeLocate => {
            let Ok(output) = CodeLocateOutputV1_10::deserialize(output) else {
                return false;
            };
            let EntityToolResponse::Success(output) = output else {
                return true;
            };
            output.data.matches.iter().all(|item| {
                item.source_ref.as_ref().is_none_or(|source| {
                    source.repository() == output.repository.repository_id
                        && source.generation() == output.generation.generation_id
                })
            }) && conditional_output_is_valid(
                &output.data.conditional_activity,
                output.repository.repository_id,
                output.generation.generation_id,
                &output.warnings,
                output.truncated,
                &output.completeness,
                output.next_cursor.0.is_some(),
            )
        }
        VerticalTool::SymbolExplain => SymbolExplainOutputV1_9::deserialize(output).is_ok(),
        VerticalTool::SymbolRelationships => {
            SymbolRelationshipsOutputV1_1::deserialize(output).is_ok()
        }
        VerticalTool::ChangeImpact => ChangeImpactOutputV1_6::deserialize(output).is_ok(),
        VerticalTool::TestsSelect => TestsSelectOutputV1_1::deserialize(output).is_ok(),
        VerticalTool::ArchitectureOverview => {
            ArchitectureOverviewOutputV1_1::deserialize(output).is_ok()
        }
        VerticalTool::ArchitectureCycles => {
            ArchitectureCyclesOutputV1_1::deserialize(output).is_ok()
        }
        VerticalTool::CodeDead => CodeDeadOutputV1_1::deserialize(output).is_ok(),
        VerticalTool::HistoryCompare => HistoryCompareOutputV1_6::deserialize(output).is_ok(),
        VerticalTool::PlanChange => PlanChangeOutputV1_1::deserialize(output).is_ok(),
        VerticalTool::ContextPack => ContextPackOutputV1_1::deserialize(output).is_ok(),
        VerticalTool::SourceRead => source_read_current_output_is_valid(input, output),
    }
}

fn typed_selected_output_is_valid(
    tool: VerticalTool,
    selection: ContractSelection,
    input: &TypedInput,
    output: &Value,
) -> bool {
    match selection {
        ContractSelection::Current => typed_output_is_valid(tool, input, output),
        ContractSelection::PreRecovery => {
            tool == VerticalTool::SourceRead && source_read_text_output_is_valid(input, output)
        }
        ContractSelection::PreActivity => match tool {
            VerticalTool::CodeLocate => CodeLocateOutputV1_9::deserialize(output).is_ok(),
            VerticalTool::SourceRead => {
                let Ok(output) = SourceReadOutputV1_1::deserialize(output) else {
                    return false;
                };
                let TypedInput::SourceRead(input) = input else {
                    return false;
                };
                let EntityToolResponse::Success(output) = output else {
                    return true;
                };
                source_read_fields_are_valid(
                    input,
                    output.repository.repository_id,
                    output.generation.generation_id,
                    output.trust,
                    output.usage.source_bytes,
                    output.data.total_source_bytes,
                    &output.data.chunks,
                )
            }
            _ => false,
        },
        ContractSelection::PreLabel => match tool {
            VerticalTool::SourceRead => {
                let Ok(output) = SourceReadOutputV1_2::deserialize(output) else {
                    return false;
                };
                let TypedInput::SourceRead(input) = input else {
                    return false;
                };
                let EntityToolResponse::Success(output) = output else {
                    return true;
                };
                let metadata_only = output.truncated
                    && output.data.stale_references.is_empty()
                    && output.data.elisions.is_empty();
                (!metadata_only || output.data.conditional_activity.iter().any(|assessment| assessment.reason.0 == Some(rootlight_mcp_contract::conditional_activity::ConditionalActivityReason::ScanIncomplete)))
                && conditional_output_is_valid(&output.data.conditional_activity, output.repository.repository_id, output.generation.generation_id, &output.warnings, output.truncated, &output.completeness, output.next_cursor.0.is_some()) && source_read_fields_are_valid(
                input,
                output.repository.repository_id,
                output.generation.generation_id,
                output.trust,
                output.usage.source_bytes,
                output.data.total_source_bytes,
                &output.data.chunks,
            )
            }
            VerticalTool::QueryAdvanced => QueryAdvancedOutputV1_6::deserialize(output).is_ok(),
            VerticalTool::CodeLocate => CodeLocateOutputV1_8::deserialize(output).is_ok(),
            VerticalTool::SymbolExplain => SymbolExplainOutputV1_8::deserialize(output).is_ok(),
            VerticalTool::ChangeImpact => ChangeImpactOutputV1_5::deserialize(output).is_ok(),
            VerticalTool::HistoryCompare => HistoryCompareOutputV1_5::deserialize(output).is_ok(),
            _ => false,
        },
        ContractSelection::Recent => match tool {
            VerticalTool::CodeLocate => CodeLocateOutputV1_7::deserialize(output).is_ok(),
            VerticalTool::SymbolExplain => SymbolExplainOutputV1_7::deserialize(output).is_ok(),
            _ => false,
        },
        ContractSelection::Previous => match tool {
            VerticalTool::SourceRead => {
                let Ok(output) = SourceReadOutput::deserialize(output) else {
                    return false;
                };
                let TypedInput::SourceRead(input) = input else {
                    return false;
                };
                source_read_output_invariants_are_valid(input, &output)
            }
            VerticalTool::CodeLocate => CodeLocateOutputV1_6::deserialize(output).is_ok(),
            VerticalTool::QueryAdvanced => QueryAdvancedOutputV1_5::deserialize(output).is_ok(),
            VerticalTool::SymbolExplain => SymbolExplainOutputV1_6::deserialize(output).is_ok(),
            VerticalTool::ChangeImpact => ChangeImpactOutputV1_4::deserialize(output).is_ok(),
            VerticalTool::HistoryCompare => HistoryCompareOutputV1_4::deserialize(output).is_ok(),
            VerticalTool::RepoIndex => RepoIndexOutputV1_2::deserialize(output).is_ok(),
            VerticalTool::RepoStatus => RepoStatusOutputV1_1::deserialize(output).is_ok(),
            VerticalTool::OperationStatus => OperationStatusOutputV1_5::deserialize(output).is_ok(),
            VerticalTool::SymbolRelationships => {
                SymbolRelationshipsOutputV1_0::deserialize(output).is_ok()
            }
            VerticalTool::TestsSelect => TestsSelectOutputV1_0::deserialize(output).is_ok(),
            VerticalTool::ArchitectureOverview => {
                ArchitectureOverviewOutputV1_0::deserialize(output).is_ok()
            }
            VerticalTool::ArchitectureCycles => {
                ArchitectureCyclesOutputV1_0::deserialize(output).is_ok()
            }
            VerticalTool::CodeDead => CodeDeadOutputV1_0::deserialize(output).is_ok(),
            VerticalTool::PlanChange => PlanChangeOutputV1_0::deserialize(output).is_ok(),
            VerticalTool::ContextPack => ContextPackOutputV1_0::deserialize(output).is_ok(),
            _ => false,
        },
        ContractSelection::Legacy => match tool {
            VerticalTool::CodeLocate => CodeLocateOutputV1_5::deserialize(output).is_ok(),
            VerticalTool::QueryAdvanced => QueryAdvancedOutputV1_4::deserialize(output).is_ok(),
            VerticalTool::SymbolExplain => SymbolExplainOutputV1_5::deserialize(output).is_ok(),
            VerticalTool::ChangeImpact => ChangeImpactOutputV1_3::deserialize(output).is_ok(),
            VerticalTool::HistoryCompare => HistoryCompareOutputV1_3::deserialize(output).is_ok(),
            VerticalTool::RepoIndex => RepoIndexOutputV1_1::deserialize(output).is_ok(),
            VerticalTool::RepoStatus => RepoStatusOutputV1_0::deserialize(output).is_ok(),
            VerticalTool::OperationStatus => OperationStatusOutputV1_4::deserialize(output).is_ok(),
            _ => false,
        },
        ContractSelection::SecondLegacy => match tool {
            VerticalTool::CodeLocate => CodeLocateOutputV1_4::deserialize(output).is_ok(),
            VerticalTool::QueryAdvanced => QueryAdvancedOutputV1_3::deserialize(output).is_ok(),
            VerticalTool::SymbolExplain => SymbolExplainOutputV1_4::deserialize(output).is_ok(),
            VerticalTool::ChangeImpact => ChangeImpactOutputV1_2::deserialize(output).is_ok(),
            VerticalTool::HistoryCompare => HistoryCompareOutputV1_2::deserialize(output).is_ok(),

            VerticalTool::OperationStatus => OperationStatusOutputV1_3::deserialize(output).is_ok(),
            _ => false,
        },
        ContractSelection::ThirdLegacy => match tool {
            VerticalTool::CodeLocate => CodeLocateOutputV1_3::deserialize(output).is_ok(),
            VerticalTool::QueryAdvanced => QueryAdvancedOutputV1_2::deserialize(output).is_ok(),
            VerticalTool::SymbolExplain => SymbolExplainOutputV1_3::deserialize(output).is_ok(),
            VerticalTool::ChangeImpact => ChangeImpactOutputV1_1::deserialize(output).is_ok(),
            VerticalTool::HistoryCompare => HistoryCompareOutputV1_1::deserialize(output).is_ok(),
            VerticalTool::OperationStatus => OperationStatusOutputV1_2::deserialize(output).is_ok(),
            _ => false,
        },
        ContractSelection::FourthLegacy => match tool {
            VerticalTool::CodeLocate => CodeLocateOutputV1_2::deserialize(output).is_ok(),
            VerticalTool::QueryAdvanced => QueryAdvancedOutputV1_1::deserialize(output).is_ok(),
            VerticalTool::SymbolExplain => SymbolExplainOutputV1_2::deserialize(output).is_ok(),
            VerticalTool::ChangeImpact => ChangeImpactOutputV1_0::deserialize(output).is_ok(),
            VerticalTool::HistoryCompare => HistoryCompareOutputV1_0::deserialize(output).is_ok(),
            VerticalTool::OperationStatus => OperationStatusOutputV1_1::deserialize(output).is_ok(),
            _ => false,
        },
        ContractSelection::FifthLegacy => match tool {
            VerticalTool::CodeLocate => CodeLocateOutputV1_1::deserialize(output).is_ok(),
            VerticalTool::QueryAdvanced => {
                rootlight_mcp_contract::context::QueryAdvancedOutput::deserialize(output).is_ok()
            }
            VerticalTool::SymbolExplain => SymbolExplainOutput::deserialize(output).is_ok(),
            _ => false,
        },
        ContractSelection::Initial => match tool {
            VerticalTool::CodeLocate => CodeLocateOutput::deserialize(output).is_ok(),
            VerticalTool::SymbolExplain => SymbolExplainOutputV1_0::deserialize(output).is_ok(),
            VerticalTool::RepoIndex => RepoIndexOutputV1_0::deserialize(output).is_ok(),
            VerticalTool::OperationStatus => OperationStatusOutputV1_0::deserialize(output).is_ok(),
            _ => false,
        },
    }
}

fn source_read_output_invariants_are_valid(
    input: &SourceReadInput,
    output: &SourceReadOutput,
) -> bool {
    let ToolResponse::Success(output) = output else {
        return true;
    };
    source_read_fields_are_valid(
        input,
        output.repository.repository_id,
        output.generation.generation_id,
        output.trust,
        output.usage.source_bytes,
        output.data.total_source_bytes,
        &output.data.chunks,
    )
}

fn source_read_current_output_is_valid(input: &TypedInput, output: &Value) -> bool {
    let Ok(output) = SourceReadOutputV1_4::deserialize(output) else {
        return false;
    };
    let EntityToolResponse::Success(output) = output else {
        return true;
    };
    let (controls, mode) = match input {
        TypedInput::SourceReadCurrent(input) => (
            input.clone().into_legacy_controls(),
            input.effective_encoding(),
        ),
        TypedInput::SourceRead(input) => (
            input.clone(),
            match input.encoding.unwrap_or(
                rootlight_mcp_contract::vertical::SourceEncodingRequest::Utf8LosslessWhenValid,
            ) {
                rootlight_mcp_contract::vertical::SourceEncodingRequest::Utf8LosslessWhenValid => {
                    SourceTextEncodingRequest::Utf8LosslessWhenValid
                }
                rootlight_mcp_contract::vertical::SourceEncodingRequest::BytesBase64 => {
                    SourceTextEncodingRequest::BytesBase64
                }
            },
        ),
        _ => return false,
    };
    let repository = output.repository.repository_id;
    let generation = output.generation.generation_id;
    let maximum = controls
        .max_source_bytes
        .into_iter()
        .chain(
            controls
                .budget
                .as_ref()
                .and_then(|budget| budget.max_source_bytes),
        )
        .min();
    let metadata_only = output.truncated
        && output.data.stale_references.is_empty()
        && output.data.elisions.is_empty();
    (output.data.source_recovery.is_none()
        || (output.coverage.status == rootlight_ir::CoverageStatus::Unknown
            && output.coverage.languages.iter().all(|language|
                language.tier == rootlight_mcp_contract::vertical::AnalysisTier::D
                && language.status == rootlight_ir::CoverageStatus::Unknown)))
        && output.trust == TrustClassification::UntrustedRepositoryData
        && output.usage.source_bytes == u64::from(output.data.total_source_bytes)
        && maximum.is_none_or(|maximum| output.data.total_source_bytes <= maximum)
        && match controls.repository { RepositorySelector::ById(selector) => selector.repository_id == repository, _ => true }
        && controls.generation.as_ref().is_none_or(|selector| match selector { GenerationSelector::Explicit(requested) => *requested == generation, _ => true })
        && output.data.chunks.iter().all(|chunk| {
            chunk.source_ref().repository() == repository && chunk.source_ref().generation() == generation && chunk.trust() == output.trust
                && matches!((mode, chunk),
                    (SourceTextEncodingRequest::LosslessText, SourceChunkV1_3::Lossless(_))
                    | (SourceTextEncodingRequest::Utf8LosslessWhenValid, SourceChunkV1_3::Legacy(rootlight_mcp_contract::vertical::SourceChunk { encoding: rootlight_mcp_contract::vertical::SourceEncoding::Utf8, .. }))
                    | (SourceTextEncodingRequest::BytesBase64, SourceChunkV1_3::Legacy(rootlight_mcp_contract::vertical::SourceChunk { encoding: rootlight_mcp_contract::vertical::SourceEncoding::Base64, .. })))
        })
        && (!metadata_only || output.data.conditional_activity.iter().any(|assessment| assessment.reason.0 == Some(rootlight_mcp_contract::conditional_activity::ConditionalActivityReason::ScanIncomplete)))
        && conditional_output_is_valid(&output.data.conditional_activity, repository, generation, &output.warnings, output.truncated, &output.completeness, output.next_cursor.0.is_some())
}

// The immutable 1.3 vocabulary is checked before sharing unchanged input/source
// invariants with 1.4. No recovery field can cross this historical boundary.
fn source_read_text_output_is_valid(input: &TypedInput, output: &Value) -> bool {
    if SourceReadOutputV1_3::deserialize(output).is_err() {
        return false;
    }
    let mut current = output.clone();
    let Some(root) = current.as_object_mut() else {
        return false;
    };
    root.insert("schema_version".into(), Value::String("1.4".into()));
    source_read_current_output_is_valid(input, &current)
}

fn source_read_fields_are_valid(
    input: &SourceReadInput,
    repository: rootlight_ids::RepositoryId,
    generation: rootlight_ids::GenerationId,
    trust: TrustClassification,
    source_bytes: u64,
    total_source_bytes: u32,
    chunks: &[rootlight_mcp_contract::vertical::SourceChunk],
) -> bool {
    if trust != TrustClassification::UntrustedRepositoryData
        || source_bytes != u64::from(total_source_bytes)
    {
        return false;
    }

    if let RepositorySelector::ById(selector) = &input.repository
        && selector.repository_id != repository
    {
        return false;
    }
    if let Some(GenerationSelector::Explicit(requested)) = input.generation.as_ref()
        && *requested != generation
    {
        return false;
    }

    let requested_source_bytes = input
        .max_source_bytes
        .into_iter()
        .chain(
            input
                .budget
                .as_ref()
                .and_then(|budget| budget.max_source_bytes),
        )
        .min();
    if requested_source_bytes.is_some_and(|maximum| total_source_bytes > maximum) {
        return false;
    }

    chunks.iter().all(|chunk| {
        chunk.source_ref.repository() == repository
            && chunk.source_ref.generation() == generation
            && chunk.trust == trust
    })
}

fn conditional_output_is_valid(
    assessments: &[rootlight_mcp_contract::conditional_activity::ConditionalActivityAssessment],
    repository: rootlight_ids::RepositoryId,
    generation: rootlight_ids::GenerationId,
    warnings: &[rootlight_mcp_contract::vertical::ResponseWarning],
    truncated: bool,
    completeness: &rootlight_mcp_contract::completeness::ResultCompleteness,
    has_cursor: bool,
) -> bool {
    use rootlight_mcp_contract::{
        completeness::{CompletenessState, LimitingResourceKind},
        conditional_activity::{ConditionalActivityReason, ConditionalActivityState},
    };
    if assessments.iter().any(|assessment| {
        assessment
            .assessed_source_ref
            .0
            .as_ref()
            .is_some_and(|source| {
                source.repository() != repository || source.generation() != generation
            })
    }) {
        return false;
    }
    let affected = assessments
        .iter()
        .filter(|assessment| assessment.activity == ConditionalActivityState::Unproven)
        .count();
    let mut activity_warnings = warnings
        .iter()
        .filter(|warning| warning.code.as_str() == "conditional_activity_unproven");
    let warning = activity_warnings.next();
    if activity_warnings.next().is_some()
        || (affected == 0 && warning.is_some())
        || (affected > 0
            && warning.is_none_or(|warning| {
                warning.message.as_str()
                    != format!("conditional activity unproven for {affected} returned items")
            }))
    {
        return false;
    }
    if assessments
        .iter()
        .any(|assessment| assessment.reason.0 == Some(ConditionalActivityReason::ScanIncomplete))
    {
        return truncated
            && completeness.state == CompletenessState::Truncated
            && !has_cursor
            && completeness.limiting_resources.iter().any(|resource| {
                matches!(
                    resource.kind,
                    LimitingResourceKind::Rows | LimitingResourceKind::MemoryBytes
                )
            });
    }
    true
}

fn list_params_are_valid(params: Option<&Value>) -> bool {
    let Some(params) = params else {
        return true;
    };
    let Some(params) = params.as_object() else {
        return false;
    };
    params.keys().all(|key| key == "_meta") && params.get("_meta").is_none_or(request_meta_is_valid)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CallParamsError {
    Invalid,
    TaskUnsupported,
}

struct DecodedCall {
    name: String,
    arguments: Map<String, Value>,
    requested_contract_version: Option<String>,
}

fn decode_call_params(params: Option<Value>) -> Result<DecodedCall, CallParamsError> {
    let Some(Value::Object(mut params)) = params else {
        return Err(CallParamsError::Invalid);
    };
    if params
        .keys()
        .any(|key| !matches!(key.as_str(), "_meta" | "name" | "arguments" | "task"))
        || params
            .get("_meta")
            .is_some_and(|value| !request_meta_is_valid(value))
    {
        return Err(CallParamsError::Invalid);
    }
    if params.contains_key("task") {
        return Err(CallParamsError::TaskUnsupported);
    }
    let requested_contract_version = params
        .remove("_meta")
        .and_then(|value| value.as_object().cloned())
        .and_then(|mut metadata| metadata.remove(TOOL_CONTRACT_VERSION_META_KEY))
        .map(|value| match value {
            Value::String(version) if valid_tool_contract_version(&version) => Ok(version),
            _ => Err(CallParamsError::Invalid),
        })
        .transpose()?;
    let Some(Value::String(name)) = params.remove("name") else {
        return Err(CallParamsError::Invalid);
    };
    if name.is_empty() || name.len() > MAX_TOOL_NAME_BYTES {
        return Err(CallParamsError::Invalid);
    }
    let arguments = match params.remove("arguments") {
        None => Map::new(),
        Some(Value::Object(arguments)) => arguments,
        Some(_) => return Err(CallParamsError::Invalid),
    };
    Ok(DecodedCall {
        name,
        arguments,
        requested_contract_version,
    })
}

fn valid_tool_contract_version(version: &str) -> bool {
    if version.is_empty() || version.len() > MAX_TOOL_CONTRACT_VERSION_BYTES {
        return false;
    }
    let Some((major, minor)) = version.split_once('.') else {
        return false;
    };
    !major.is_empty()
        && !minor.is_empty()
        && major.bytes().all(|byte| byte.is_ascii_digit())
        && minor.bytes().all(|byte| byte.is_ascii_digit())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ToolResultError {
    Limit,
    Serialize,
}

fn tool_success(structured: Value) -> Result<HandlerResponse, ToolResultError> {
    tool_result(structured, false)
}

fn tool_error(
    contract: &ToolContract,
    selection: ContractSelection,
    error: PublicError,
) -> Result<HandlerResponse, ToolResultError> {
    let schema_version = selection.error_schema_version(contract.tool);
    let mut error = serde_json::to_value(error).map_err(|_| ToolResultError::Serialize)?;
    select_public_error_version(contract.tool, selection, &mut error)
        .map_err(|_| ToolResultError::Serialize)?;
    let structured = json!({
        "schema_version": schema_version,
        "error": error,
    });
    if !contract.output_validator(selection).is_valid(&structured)
        || !typed_selected_error_output_is_valid(contract.tool, selection, &structured)
    {
        return Err(ToolResultError::Serialize);
    }
    tool_result(structured, true)
}

fn unsupported_contract_version_error(
    contract: &ToolContract,
) -> Result<PublicError, ToolResultError> {
    let supported = SafeLabel::parse(contract.tool.contract_version())
        .map_err(|_| ToolResultError::Serialize)?;
    PublicError::builder(
        ErrorCode::ProtocolMismatch,
        "tool contract version is unsupported",
    )
    .detail(
        DetailKey::parse("supported_version").map_err(|_| ToolResultError::Serialize)?,
        PublicValue::Label(supported),
    )
    .next_action(NextAction::SelectSupportedVersion)
    .build()
    .map_err(|_| ToolResultError::Serialize)
}

fn retained_entity_contract_error(contract: &ToolContract) -> Result<PublicError, ToolResultError> {
    let version = SafeLabel::parse(contract.tool.contract_version())
        .map_err(|_| ToolResultError::Serialize)?;
    PublicError::builder(
        ErrorCode::ProtocolMismatch,
        if contract.tool == VerticalTool::SourceRead {
            "tool contract version is unsupported"
        } else {
            "tool result requires the current entity contract"
        },
    )
    .detail(
        DetailKey::parse("supported_version").map_err(|_| ToolResultError::Serialize)?,
        PublicValue::Label(version),
    )
    .next_action(NextAction::SelectSupportedVersion)
    .build()
    .map_err(|_| ToolResultError::Serialize)
}

fn requires_entity_contract(
    tool: VerticalTool,
    selection: ContractSelection,
    output: &Value,
) -> bool {
    if tool == VerticalTool::SourceRead
        && selection != ContractSelection::Current
        && output
            .pointer("/data/source_recovery")
            .is_some_and(|recovery| !recovery.is_null())
    {
        return true;
    }
    if (tool == VerticalTool::CodeLocate && selection != ContractSelection::Current
        || tool == VerticalTool::SourceRead
            && matches!(selection.schema_version(tool), "1.0" | "1.1"))
        && output
            .pointer("/data/conditional_activity")
            .and_then(Value::as_array)
            .is_some_and(|assessments| !assessments.is_empty())
    {
        return true;
    }
    let origin_path = match tool {
        VerticalTool::CodeLocate => Some("/data/matches"),
        VerticalTool::SourceRead => Some("/data/chunks"),
        _ => None,
    };
    if !matches!(
        selection,
        ContractSelection::Current
            | ContractSelection::PreRecovery
            | ContractSelection::PreActivity
            | ContractSelection::PreLabel
    ) && origin_path.is_some_and(|path| {
        output
            .pointer(path)
            .and_then(Value::as_array)
            .is_some_and(|items| {
                items.iter().any(|item| {
                    item.get("extracted_from")
                        .is_some_and(|origin| !origin.is_null())
                })
            })
    }) {
        return true;
    }
    let is_new_kind = |value: Option<&Value>| match value.and_then(Value::as_str) {
        Some("statement_label") => !matches!(
            selection,
            ContractSelection::Current | ContractSelection::PreActivity
        ),
        Some("import" | "export") => match tool {
            VerticalTool::CodeLocate => matches!(
                selection.schema_version(tool),
                "1.0" | "1.1" | "1.2" | "1.3" | "1.4"
            ),
            VerticalTool::QueryAdvanced => matches!(
                selection.schema_version(tool),
                "1.0" | "1.1" | "1.2" | "1.3" | "1.4"
            ),
            VerticalTool::SymbolExplain => matches!(
                selection.schema_version(tool),
                "1.0" | "1.1" | "1.2" | "1.3" | "1.4" | "1.5"
            ),
            _ => false,
        },
        Some("document_section" | "link_definition") => match tool {
            VerticalTool::CodeLocate | VerticalTool::QueryAdvanced => {
                matches!(
                    selection.schema_version(tool),
                    "1.0" | "1.1" | "1.2" | "1.3"
                )
            }
            VerticalTool::SymbolExplain
            | VerticalTool::ChangeImpact
            | VerticalTool::HistoryCompare => {
                matches!(
                    selection.schema_version(tool),
                    "1.0" | "1.1" | "1.2" | "1.3" | "1.4"
                )
            }
            _ => false,
        },
        Some("event" | "error_declaration" | "modifier") => match tool {
            VerticalTool::CodeLocate | VerticalTool::QueryAdvanced => {
                matches!(selection.schema_version(tool), "1.0" | "1.1" | "1.2")
            }
            VerticalTool::SymbolExplain
            | VerticalTool::ChangeImpact
            | VerticalTool::HistoryCompare => {
                matches!(
                    selection.schema_version(tool),
                    "1.0" | "1.1" | "1.2" | "1.3"
                )
            }
            _ => false,
        },
        Some("database_object") => {
            matches!(
                tool,
                VerticalTool::CodeLocate
                    | VerticalTool::SymbolExplain
                    | VerticalTool::QueryAdvanced
            ) && match tool {
                VerticalTool::CodeLocate | VerticalTool::QueryAdvanced => {
                    matches!(selection.schema_version(tool), "1.0" | "1.1")
                }
                VerticalTool::SymbolExplain => {
                    matches!(selection.schema_version(tool), "1.0" | "1.1" | "1.2")
                }
                _ => false,
            }
        }
        Some("markup_element" | "markup_attribute") => match tool {
            VerticalTool::CodeLocate | VerticalTool::QueryAdvanced => {
                selection.schema_version(tool) == "1.0"
            }
            VerticalTool::SymbolExplain => matches!(selection.schema_version(tool), "1.0" | "1.1"),
            VerticalTool::ChangeImpact | VerticalTool::HistoryCompare => {
                matches!(selection.schema_version(tool), "1.0" | "1.1" | "1.2")
            }
            _ => false,
        },
        Some("style_rule" | "keyframes") => match tool {
            VerticalTool::CodeLocate | VerticalTool::QueryAdvanced => {
                selection.schema_version(tool) == "1.0"
            }
            _ => matches!(selection.schema_version(tool), "1.0" | "1.1"),
        },
        Some("build_target") => match tool {
            VerticalTool::CodeLocate | VerticalTool::SymbolExplain => !matches!(
                selection.schema_version(tool),
                "1.7" | "1.8" | "1.9" | "1.10"
            ),
            VerticalTool::QueryAdvanced => !matches!(selection.schema_version(tool), "1.6" | "1.7"),
            _ => false,
        },
        _ => false,
    };
    let items = |pointer| {
        output
            .pointer(pointer)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
    };
    match tool {
        VerticalTool::CodeLocate => {
            items("/data/matches").any(|item| is_new_kind(item.get("kind")))
        }
        VerticalTool::QueryAdvanced => {
            items("/data/rows").any(|item| is_new_kind(item.get("kind")))
        }
        VerticalTool::SymbolExplain => {
            items("/data/symbols").any(|item| is_new_kind(item.get("kind")))
        }
        VerticalTool::ChangeImpact => {
            items("/data/resolved_changes").any(|item| is_new_kind(item.get("kind")))
                || items("/data/impacted").any(|group| {
                    group
                        .get("dependents")
                        .and_then(Value::as_array)
                        .into_iter()
                        .flatten()
                        .any(|item| is_new_kind(item.get("kind")))
                })
        }
        VerticalTool::HistoryCompare => {
            items("/data/changes").any(|item| is_new_kind(item.get("entity_kind")))
        }
        _ => false,
    }
}

fn code_occurrences_output_is_valid(input: &TypedInput, output: &Value) -> bool {
    let Ok(output) = CodeOccurrencesOutput::deserialize(output) else {
        return false;
    };
    let rootlight_mcp_contract::source_entity::EntityToolResponse::Success(output) = output else {
        return true;
    };
    let TypedInput::CodeOccurrences(input) = input else {
        return false;
    };
    output.is_valid_for(input)
}

fn source_editorconfig_output_is_valid(input: &TypedInput, output: &Value) -> bool {
    let Ok(output) = SourceEditorConfigOutput::deserialize(output) else {
        return false;
    };
    let rootlight_mcp_contract::source_entity::EntityToolResponse::Success(output) = output else {
        return true;
    };
    let TypedInput::SourceEditorConfig(input) = input else {
        return false;
    };
    output.is_valid_for(input)
}

fn source_find_output_is_valid(input: &TypedInput, output: &Value) -> bool {
    let Ok(output) = SourceFindOutput::deserialize(output) else {
        return false;
    };
    let SourceFindOutput::Success(output) = output else {
        return true;
    };
    let TypedInput::SourceFind(input) = input else {
        return false;
    };
    let RepositorySelector::ById(repository) = &input.repository else {
        return false;
    };
    let width = match output.data.file.encoding {
        rootlight_mcp_contract::source_text::SourceTextEncoding::Utf8 => {
            u64::try_from(input.literal.len()).ok()
        }
        rootlight_mcp_contract::source_text::SourceTextEncoding::Utf16Le
        | rootlight_mcp_contract::source_text::SourceTextEncoding::Utf16Be => {
            u64::try_from(input.literal.encode_utf16().count())
                .ok()
                .and_then(|units| units.checked_mul(2))
        }
    };
    repository.repository_id == output.repository.repository_id
        && input.file_id == output.data.file.id
        && input
            .generation
            .as_ref()
            .is_none_or(|selected| match selected {
                GenerationSelector::Explicit(generation) => *generation == output.generation,
                GenerationSelector::Active(_) => true,
            })
        && output.data.matches.len() <= usize::from(input.effective_maximum_matches())
        && input
            .budget
            .as_ref()
            .and_then(|budget| budget.max_results)
            .is_none_or(|maximum| output.data.matches.len() <= usize::from(maximum))
        && output.data.scanned_end_byte - output.data.scanned_start_byte
            <= input.effective_maximum_scan_bytes()
        && output.data.matches.iter().all(|source| {
            source
                .span()
                .end_byte()
                .checked_sub(source.span().start_byte())
                == width
        })
}

fn typed_error_output_is_valid(tool: VerticalTool, output: &Value) -> bool {
    match tool {
        VerticalTool::SourceFind => SourceFindOutput::deserialize(output).is_ok(),
        VerticalTool::CodeOccurrences => CodeOccurrencesOutput::deserialize(output).is_ok(),
        VerticalTool::SourceEditorConfig => SourceEditorConfigOutput::deserialize(output).is_ok(),
        VerticalTool::RepoIndex => RepoIndexOutput::deserialize(output).is_ok(),
        VerticalTool::RepoStatus => RepoStatusOutput::deserialize(output).is_ok(),
        VerticalTool::RepoList | VerticalTool::FlowTrace | VerticalTool::QueryBatch => true,
        VerticalTool::QueryAdvanced => QueryAdvancedOutputV1_7::deserialize(output).is_ok(),
        VerticalTool::OperationStatus => OperationStatusOutput::deserialize(output).is_ok(),
        VerticalTool::CodeLocate => CodeLocateOutputV1_10::deserialize(output).is_ok(),
        VerticalTool::SymbolExplain => SymbolExplainOutputV1_9::deserialize(output).is_ok(),
        VerticalTool::SymbolRelationships => {
            SymbolRelationshipsOutputV1_1::deserialize(output).is_ok()
        }
        VerticalTool::ChangeImpact => ChangeImpactOutputV1_6::deserialize(output).is_ok(),
        VerticalTool::TestsSelect => TestsSelectOutputV1_1::deserialize(output).is_ok(),
        VerticalTool::ArchitectureOverview => {
            ArchitectureOverviewOutputV1_1::deserialize(output).is_ok()
        }
        VerticalTool::ArchitectureCycles => {
            ArchitectureCyclesOutputV1_1::deserialize(output).is_ok()
        }
        VerticalTool::CodeDead => CodeDeadOutputV1_1::deserialize(output).is_ok(),
        VerticalTool::HistoryCompare => HistoryCompareOutputV1_6::deserialize(output).is_ok(),
        VerticalTool::PlanChange => PlanChangeOutputV1_1::deserialize(output).is_ok(),
        VerticalTool::ContextPack => ContextPackOutputV1_1::deserialize(output).is_ok(),
        VerticalTool::SourceRead => SourceReadOutputV1_4::deserialize(output).is_ok(),
    }
}

fn typed_selected_error_output_is_valid(
    tool: VerticalTool,
    selection: ContractSelection,
    output: &Value,
) -> bool {
    match selection {
        ContractSelection::Current => typed_error_output_is_valid(tool, output),
        ContractSelection::PreRecovery => {
            tool == VerticalTool::SourceRead && SourceReadOutputV1_3::deserialize(output).is_ok()
        }
        ContractSelection::PreActivity => match tool {
            VerticalTool::CodeLocate => CodeLocateOutputV1_9::deserialize(output).is_ok(),
            VerticalTool::SourceRead => SourceReadOutputV1_1::deserialize(output).is_ok(),
            _ => false,
        },
        ContractSelection::PreLabel => match tool {
            VerticalTool::SourceRead => SourceReadOutputV1_2::deserialize(output).is_ok(),
            VerticalTool::QueryAdvanced => QueryAdvancedOutputV1_6::deserialize(output).is_ok(),
            VerticalTool::CodeLocate => CodeLocateOutputV1_8::deserialize(output).is_ok(),
            VerticalTool::SymbolExplain => SymbolExplainOutputV1_8::deserialize(output).is_ok(),
            VerticalTool::ChangeImpact => ChangeImpactOutputV1_5::deserialize(output).is_ok(),
            VerticalTool::HistoryCompare => HistoryCompareOutputV1_5::deserialize(output).is_ok(),
            _ => false,
        },
        ContractSelection::Recent => match tool {
            VerticalTool::CodeLocate => CodeLocateOutputV1_7::deserialize(output).is_ok(),
            VerticalTool::SymbolExplain => SymbolExplainOutputV1_7::deserialize(output).is_ok(),
            _ => false,
        },
        ContractSelection::Previous => match tool {
            VerticalTool::SourceRead => SourceReadOutput::deserialize(output).is_ok(),
            VerticalTool::CodeLocate => CodeLocateOutputV1_6::deserialize(output).is_ok(),
            VerticalTool::QueryAdvanced => QueryAdvancedOutputV1_5::deserialize(output).is_ok(),
            VerticalTool::SymbolExplain => SymbolExplainOutputV1_6::deserialize(output).is_ok(),
            VerticalTool::ChangeImpact => ChangeImpactOutputV1_4::deserialize(output).is_ok(),
            VerticalTool::HistoryCompare => HistoryCompareOutputV1_4::deserialize(output).is_ok(),
            VerticalTool::RepoIndex => RepoIndexOutputV1_2::deserialize(output).is_ok(),
            VerticalTool::RepoStatus => RepoStatusOutputV1_1::deserialize(output).is_ok(),
            VerticalTool::OperationStatus => OperationStatusOutputV1_5::deserialize(output).is_ok(),
            VerticalTool::SymbolRelationships => {
                SymbolRelationshipsOutputV1_0::deserialize(output).is_ok()
            }
            VerticalTool::TestsSelect => TestsSelectOutputV1_0::deserialize(output).is_ok(),
            VerticalTool::ArchitectureOverview => {
                ArchitectureOverviewOutputV1_0::deserialize(output).is_ok()
            }
            VerticalTool::ArchitectureCycles => {
                ArchitectureCyclesOutputV1_0::deserialize(output).is_ok()
            }
            VerticalTool::CodeDead => CodeDeadOutputV1_0::deserialize(output).is_ok(),
            VerticalTool::PlanChange => PlanChangeOutputV1_0::deserialize(output).is_ok(),
            VerticalTool::ContextPack => ContextPackOutputV1_0::deserialize(output).is_ok(),
            _ => false,
        },
        ContractSelection::Legacy => match tool {
            VerticalTool::CodeLocate => CodeLocateOutputV1_5::deserialize(output).is_ok(),
            VerticalTool::QueryAdvanced => QueryAdvancedOutputV1_4::deserialize(output).is_ok(),
            VerticalTool::SymbolExplain => SymbolExplainOutputV1_5::deserialize(output).is_ok(),
            VerticalTool::ChangeImpact => ChangeImpactOutputV1_3::deserialize(output).is_ok(),
            VerticalTool::HistoryCompare => HistoryCompareOutputV1_3::deserialize(output).is_ok(),
            VerticalTool::RepoIndex => RepoIndexOutputV1_1::deserialize(output).is_ok(),
            VerticalTool::RepoStatus => RepoStatusOutputV1_0::deserialize(output).is_ok(),
            VerticalTool::OperationStatus => OperationStatusOutputV1_4::deserialize(output).is_ok(),
            _ => false,
        },
        ContractSelection::SecondLegacy => match tool {
            VerticalTool::CodeLocate => CodeLocateOutputV1_4::deserialize(output).is_ok(),
            VerticalTool::QueryAdvanced => QueryAdvancedOutputV1_3::deserialize(output).is_ok(),
            VerticalTool::SymbolExplain => SymbolExplainOutputV1_4::deserialize(output).is_ok(),
            VerticalTool::ChangeImpact => ChangeImpactOutputV1_2::deserialize(output).is_ok(),
            VerticalTool::HistoryCompare => HistoryCompareOutputV1_2::deserialize(output).is_ok(),

            VerticalTool::OperationStatus => OperationStatusOutputV1_3::deserialize(output).is_ok(),
            _ => false,
        },
        ContractSelection::ThirdLegacy => match tool {
            VerticalTool::CodeLocate => CodeLocateOutputV1_3::deserialize(output).is_ok(),
            VerticalTool::QueryAdvanced => QueryAdvancedOutputV1_2::deserialize(output).is_ok(),
            VerticalTool::SymbolExplain => SymbolExplainOutputV1_3::deserialize(output).is_ok(),
            VerticalTool::ChangeImpact => ChangeImpactOutputV1_1::deserialize(output).is_ok(),
            VerticalTool::HistoryCompare => HistoryCompareOutputV1_1::deserialize(output).is_ok(),
            VerticalTool::OperationStatus => OperationStatusOutputV1_2::deserialize(output).is_ok(),
            _ => false,
        },
        ContractSelection::FourthLegacy => match tool {
            VerticalTool::CodeLocate => CodeLocateOutputV1_2::deserialize(output).is_ok(),
            VerticalTool::QueryAdvanced => QueryAdvancedOutputV1_1::deserialize(output).is_ok(),
            VerticalTool::SymbolExplain => SymbolExplainOutputV1_2::deserialize(output).is_ok(),
            VerticalTool::ChangeImpact => ChangeImpactOutputV1_0::deserialize(output).is_ok(),
            VerticalTool::HistoryCompare => HistoryCompareOutputV1_0::deserialize(output).is_ok(),
            VerticalTool::OperationStatus => OperationStatusOutputV1_1::deserialize(output).is_ok(),
            _ => false,
        },
        ContractSelection::FifthLegacy => match tool {
            VerticalTool::CodeLocate => CodeLocateOutputV1_1::deserialize(output).is_ok(),
            VerticalTool::QueryAdvanced => {
                rootlight_mcp_contract::context::QueryAdvancedOutput::deserialize(output).is_ok()
            }
            VerticalTool::SymbolExplain => SymbolExplainOutput::deserialize(output).is_ok(),
            _ => false,
        },
        ContractSelection::Initial => match tool {
            VerticalTool::CodeLocate => CodeLocateOutput::deserialize(output).is_ok(),
            VerticalTool::SymbolExplain => SymbolExplainOutputV1_0::deserialize(output).is_ok(),
            VerticalTool::RepoIndex => RepoIndexOutputV1_0::deserialize(output).is_ok(),
            VerticalTool::OperationStatus => OperationStatusOutputV1_0::deserialize(output).is_ok(),
            _ => false,
        },
    }
}

fn select_output_version(
    tool: VerticalTool,
    selection: ContractSelection,
    mut output: Value,
) -> Result<Value, ()> {
    if selection == ContractSelection::PreRecovery {
        if tool != VerticalTool::SourceRead
            || output
                .pointer("/data/source_recovery")
                .is_some_and(|value| !value.is_null())
        {
            return Err(());
        }
        let mut current = select_output_version(tool, ContractSelection::Current, output)?;
        current
            .as_object_mut()
            .ok_or(())?
            .insert("schema_version".into(), Value::String("1.3".into()));
        current
            .get_mut("data")
            .and_then(Value::as_object_mut)
            .ok_or(())?
            .remove("source_recovery");
        return Ok(current);
    }
    if selection == ContractSelection::Current {
        if tool == VerticalTool::SourceRead {
            let data = output
                .get_mut("data")
                .and_then(Value::as_object_mut)
                .ok_or(())?;
            if !data.contains_key("total_text_bytes") {
                let total = data
                    .get("chunks")
                    .and_then(Value::as_array)
                    .ok_or(())?
                    .iter()
                    .try_fold(0_u64, |total, chunk| {
                        let bytes = match chunk.get("encoding").and_then(Value::as_str).ok_or(())? {
                            "utf8" => u64::try_from(
                                chunk
                                    .get("content")
                                    .and_then(Value::as_str)
                                    .ok_or(())?
                                    .len(),
                            )
                            .map_err(|_| ())?,
                            "base64" => 0,
                            _ => return Err(()),
                        };
                        total.checked_add(bytes).ok_or(())
                    })?;
                data.insert("total_text_bytes".into(), Value::from(total));
            }
        }
        output.as_object_mut().ok_or(())?.insert(
            "schema_version".to_owned(),
            Value::String(selection.schema_version(tool).to_owned()),
        );
        return Ok(output);
    }
    let root = output.as_object_mut().ok_or(())?;
    root.insert(
        "schema_version".to_owned(),
        Value::String(selection.schema_version(tool).to_owned()),
    );
    let data = root
        .get_mut("data")
        .and_then(Value::as_object_mut)
        .ok_or(())?;
    if tool == VerticalTool::SourceRead {
        if data
            .get("source_recovery")
            .is_some_and(|value| !value.is_null())
        {
            return Err(());
        }
        data.remove("source_recovery");
        data.remove("total_text_bytes");
        if data
            .get("chunks")
            .and_then(Value::as_array)
            .ok_or(())?
            .iter()
            .any(|chunk| chunk.get("encoding").and_then(Value::as_str) == Some("lossless_text"))
        {
            return Err(());
        }
    }
    if tool == VerticalTool::CodeLocate
        || tool == VerticalTool::SourceRead
            && matches!(selection.schema_version(tool), "1.0" | "1.1")
    {
        if data
            .get("conditional_activity")
            .and_then(Value::as_array)
            .is_none_or(|assessments| !assessments.is_empty())
        {
            return Err(());
        }
        data.remove("conditional_activity");
    }
    if !matches!(
        selection,
        ContractSelection::PreActivity | ContractSelection::PreLabel
    ) && matches!(tool, VerticalTool::CodeLocate | VerticalTool::SymbolExplain)
    {
        coarsen_retained_entity_kinds(tool, data)?;
    }
    if tool == VerticalTool::OperationStatus {
        select_public_error_version(tool, selection, data.get_mut("error").ok_or(())?)?;
        retain_operation_invalidation_trace_prefix(data)?;
    }
    match tool {
        VerticalTool::RepoIndex => match selection {
            ContractSelection::Previous | ContractSelection::Legacy => {
                reject_retained_rebuild_mode(data)?;
            }
            ContractSelection::Initial => {
                reject_retained_rebuild_mode(data)?;
                data.remove("semantic_operation_id");
            }
            ContractSelection::Current
            | ContractSelection::PreRecovery
            | ContractSelection::PreActivity
            | ContractSelection::PreLabel
            | ContractSelection::Recent
            | ContractSelection::SecondLegacy
            | ContractSelection::ThirdLegacy
            | ContractSelection::FourthLegacy
            | ContractSelection::FifthLegacy => return Err(()),
        },
        VerticalTool::RepoStatus => match selection {
            ContractSelection::Previous => {
                data.remove("logical_snapshot");
            }
            ContractSelection::Legacy => {
                data.remove("logical_snapshot");
                data.remove("retained_durable_bytes");
            }
            ContractSelection::Current
            | ContractSelection::PreRecovery
            | ContractSelection::PreActivity
            | ContractSelection::PreLabel
            | ContractSelection::Recent
            | ContractSelection::SecondLegacy
            | ContractSelection::ThirdLegacy
            | ContractSelection::FourthLegacy
            | ContractSelection::FifthLegacy
            | ContractSelection::Initial => return Err(()),
        },
        VerticalTool::OperationStatus => match selection {
            ContractSelection::Previous => {
                remove_operation_deadline(data)?;
            }
            ContractSelection::Legacy => {
                remove_operation_deadline(data)?;
                data.remove("planning");
            }
            ContractSelection::SecondLegacy => {
                remove_operation_deadline(data)?;
                data.remove("planning");
                strip_clean_rebuild_incremental_evidence(data)?;
            }
            ContractSelection::ThirdLegacy => {
                remove_operation_deadline(data)?;
                data.remove("planning");
                strip_clean_rebuild_incremental_evidence(data)?;
                remove_operation_fact_work(data)?;
            }
            ContractSelection::FourthLegacy => {
                remove_operation_deadline(data)?;
                data.remove("planning");
                strip_clean_rebuild_incremental_evidence(data)?;
                remove_operation_fact_work(data)?;
                let resources = data
                    .get_mut("operation")
                    .and_then(Value::as_object_mut)
                    .and_then(|operation| operation.get_mut("resources"))
                    .and_then(Value::as_object_mut)
                    .ok_or(())?;
                resources.remove("retained_durable_bytes");
            }
            ContractSelection::FifthLegacy => return Err(()),
            ContractSelection::Initial => {
                remove_operation_deadline(data)?;
                data.remove("semantic_operation_id");
                data.remove("index_stage");
                data.remove("planning");
                data.remove("incremental");
                let resources = data
                    .get_mut("operation")
                    .and_then(Value::as_object_mut)
                    .and_then(|operation| operation.get_mut("resources"))
                    .and_then(Value::as_object_mut)
                    .ok_or(())?;
                for field in [
                    "bytes_examined",
                    "referenced_bytes",
                    "newly_written_bytes",
                    "reserved_memory_bytes",
                    "owned_memory_bytes",
                    "retained_durable_bytes",
                ] {
                    resources.remove(field);
                }
            }
            ContractSelection::Current
            | ContractSelection::PreRecovery
            | ContractSelection::PreActivity
            | ContractSelection::PreLabel
            | ContractSelection::Recent => return Err(()),
        },
        VerticalTool::SymbolExplain => {
            if selection.schema_version(tool) != "1.0" {
                return Ok(output);
            }
            let symbols = data
                .get_mut("symbols")
                .and_then(Value::as_array_mut)
                .ok_or(())?;
            for symbol in symbols {
                let symbol = symbol.as_object_mut().ok_or(())?;
                symbol.remove("qualified_name");
                symbol.remove("container");
                symbol.remove("relation_samples");
                symbol.remove("source_preview");
                symbol.remove("section_gaps");
                let provenance = symbol
                    .get_mut("provenance")
                    .and_then(Value::as_array_mut)
                    .ok_or(())?;
                for item in provenance {
                    let item = item.as_object_mut().ok_or(())?;
                    item.remove("frontend_version");
                    item.remove("rule");
                }
            }
        }
        VerticalTool::SymbolRelationships => {
            let groups = data
                .get_mut("groups")
                .and_then(Value::as_array_mut)
                .ok_or(())?;
            for group in groups {
                let items = group
                    .get_mut("items")
                    .and_then(Value::as_array_mut)
                    .ok_or(())?;
                for item in items {
                    let provenance = item
                        .get_mut("provenance")
                        .and_then(Value::as_array_mut)
                        .ok_or(())?;
                    for evidence in provenance {
                        let evidence = evidence.as_object_mut().ok_or(())?;
                        evidence.remove("frontend_version");
                        evidence.remove("rule");
                    }
                }
            }
        }
        VerticalTool::CodeLocate
        | VerticalTool::QueryAdvanced
        | VerticalTool::ChangeImpact
        | VerticalTool::SourceRead => {}
        VerticalTool::TestsSelect => {
            let tests = data
                .get_mut("tests")
                .and_then(Value::as_array_mut)
                .ok_or(())?;
            for test in tests {
                test.as_object_mut().ok_or(())?.remove("framework");
            }
            data.get_mut("coverage_strategy")
                .and_then(Value::as_object_mut)
                .ok_or(())?
                .remove("build_target_signals");
        }
        VerticalTool::ArchitectureOverview => {
            let components = data
                .get_mut("components")
                .and_then(Value::as_array_mut)
                .ok_or(())?;
            for component in components {
                let component = component.as_object_mut().ok_or(())?;
                component.remove("file_count");
                component.remove("source_refs");
            }
            let hotspots = data
                .get_mut("hotspots")
                .and_then(Value::as_array_mut)
                .ok_or(())?;
            for hotspot in hotspots {
                let hotspot = hotspot.as_object_mut().ok_or(())?;
                hotspot.remove("ownership_signal");
                hotspot.remove("test_signal");
            }
        }
        VerticalTool::ArchitectureCycles => {
            let components = data
                .get_mut("components")
                .and_then(Value::as_array_mut)
                .ok_or(())?;
            for component in components {
                let component = component.as_object_mut().ok_or(())?;
                component.remove("edge_weight");
                component.remove("change_risk");
                component.remove("break_cost");
            }
            data.remove("projection");
        }
        VerticalTool::CodeDead => {
            let candidates = data
                .get_mut("candidates")
                .and_then(Value::as_array_mut)
                .ok_or(())?;
            for candidate in candidates {
                let candidate = candidate.as_object_mut().ok_or(())?;
                candidate.remove("reachability");
                candidate.remove("uncertainty");
            }
            data.get_mut("entry_points")
                .and_then(Value::as_object_mut)
                .ok_or(())?
                .remove("entry_symbols");
            data.remove("coverage_caveats");
        }
        VerticalTool::HistoryCompare | VerticalTool::PlanChange | VerticalTool::ContextPack => {}
        _ => return Err(()),
    }
    Ok(output)
}

fn coarsen_retained_entity_kinds(
    tool: VerticalTool,
    data: &mut Map<String, Value>,
) -> Result<(), ()> {
    let field = match tool {
        VerticalTool::CodeLocate => "matches",
        VerticalTool::SymbolExplain => "symbols",
        _ => return Err(()),
    };
    let items = data
        .get_mut(field)
        .and_then(Value::as_array_mut)
        .ok_or(())?;
    for item in items {
        let kind = item
            .as_object_mut()
            .and_then(|item| item.get_mut("kind"))
            .ok_or(())?;
        let precise = kind.as_str().ok_or(())?;
        let broad = match precise {
            "namespace" => "module",
            "class" | "struct" | "enum" | "union" | "type_alias" | "trait" | "interface"
            | "protocol" | "type_parameter" => "type",
            "closure" => "function",
            "constructor" => "method",
            "property" => "field",
            "parameter" => "variable",
            "configuration_key" => "configuration",
            _ => continue,
        };
        *kind = Value::String(broad.to_owned());
    }
    Ok(())
}

fn remove_operation_fact_work(data: &mut Map<String, Value>) -> Result<(), ()> {
    let Some(incremental) = data.get_mut("incremental") else {
        return Ok(());
    };
    if incremental.is_null() {
        return Ok(());
    }
    incremental.as_object_mut().ok_or(())?.remove("fact_work");
    Ok(())
}

fn retain_operation_invalidation_trace_prefix(data: &mut Map<String, Value>) -> Result<(), ()> {
    let Some(incremental) = data.get_mut("incremental") else {
        return Ok(());
    };
    if incremental.is_null() {
        return Ok(());
    }
    let Some(trace) = incremental
        .as_object_mut()
        .ok_or(())?
        .get_mut("invalidation_trace")
    else {
        return Ok(());
    };
    let trace = trace.as_object_mut().ok_or(())?;
    let entries = trace
        .get_mut("entries")
        .and_then(Value::as_array_mut)
        .ok_or(())?;
    let first_unrepresentable = entries.iter().position(|entry| {
        rootlight_mcp_contract::vertical::OperationInvalidationTraceEntry::deserialize(entry)
            .is_err()
    });
    if let Some(first_unrepresentable) = first_unrepresentable {
        // The trace is a deterministic prefix, not a filterable sample: later
        // decisions cannot leapfrog an input the retained vocabulary omits.
        entries.truncate(first_unrepresentable);
        trace.insert("complete".into(), Value::Bool(false));
    }
    Ok(())
}

fn remove_operation_deadline(data: &mut Map<String, Value>) -> Result<(), ()> {
    data.get_mut("operation")
        .and_then(Value::as_object_mut)
        .ok_or(())?
        .remove("deadline_unix_ms");
    Ok(())
}

fn strip_clean_rebuild_incremental_evidence(data: &mut Map<String, Value>) -> Result<(), ()> {
    let Some(incremental) = data.get("incremental") else {
        return Ok(());
    };
    if incremental.is_null() {
        return Ok(());
    }
    let build_strategy = incremental
        .as_object()
        .and_then(|incremental| incremental.get("build_strategy"))
        .and_then(Value::as_str)
        .ok_or(())?;
    if build_strategy == "clean_rebuild" {
        data.remove("incremental");
    }
    Ok(())
}

fn reject_retained_rebuild_mode(data: &Map<String, Value>) -> Result<(), ()> {
    let mode = data
        .get("accepted_plan")
        .and_then(Value::as_object)
        .and_then(|plan| plan.get("mode"))
        .and_then(Value::as_str)
        .ok_or(())?;
    if mode == "rebuild" {
        return Err(());
    }
    Ok(())
}

fn select_public_error_version(
    tool: VerticalTool,
    selection: ContractSelection,
    error: &mut Value,
) -> Result<(), ()> {
    // Only repository operations expose configuration/catalog mutations in
    // their error vocabulary; other current tools retain the baseline hints.
    let retains_extended_actions = matches!(
        (tool, selection),
        (
            VerticalTool::RepoIndex,
            ContractSelection::Current | ContractSelection::Previous
        ) | (
            VerticalTool::OperationStatus,
            ContractSelection::Current
                | ContractSelection::Previous
                | ContractSelection::Legacy
                | ContractSelection::SecondLegacy
        )
    );
    if retains_extended_actions || error.is_null() {
        return Ok(());
    }
    let actions = error
        .as_object_mut()
        .and_then(|error| error.get_mut("next_actions"))
        .and_then(Value::as_array_mut)
        .ok_or(())?;
    actions.retain(|action| {
        !matches!(
            action.get("action").and_then(Value::as_str),
            Some("update_configuration" | "delete_repository")
        )
    });
    Ok(())
}

fn tool_result(structured: Value, is_error: bool) -> Result<HandlerResponse, ToolResultError> {
    // The conservative one-third cap accounts for the structured object, its
    // text mirror, worst-case JSON string escaping, and the JSON-RPC ID reserve.
    if !serialized_json_fits(&structured, MAX_TOOL_STRUCTURED_BYTES) {
        return Err(ToolResultError::Limit);
    }
    let text = serde_json::to_string(&structured).map_err(|_| ToolResultError::Serialize)?;
    let result = Map::from_iter([
        ("content".to_owned(), text_content(text)),
        ("structuredContent".to_owned(), structured),
        ("isError".to_owned(), Value::Bool(is_error)),
    ]);
    if !serialized_json_fits(&result, MAX_TOOL_RESULT_BYTES) {
        return Err(ToolResultError::Limit);
    }
    Ok(HandlerResponse::Success(result))
}

fn text_content(text: String) -> Value {
    json!([{"type": "text", "text": text}])
}

fn cancel_or(cancellation: &RequestCancellation, response: HandlerResponse) -> HandlerResponse {
    if cancellation.is_cancelled() {
        HandlerResponse::Cancelled
    } else {
        response
    }
}

const fn internal_tool_error(message: &'static str) -> HandlerResponse {
    HandlerResponse::error(INTERNAL_ERROR, message)
}

/// Failure while constructing the server-owned tool registry.
#[derive(Debug, Error)]
pub enum ToolRegistryError {
    /// A checked schema artifact is not valid JSON object syntax.
    #[error("checked MCP {direction} schema for {tool:?} is invalid")]
    ParseSchema {
        /// Affected tool.
        tool: VerticalTool,
        /// Input or output.
        direction: &'static str,
        /// JSON parse failure.
        #[source]
        source: serde_json::Error,
    },
    /// A checked schema artifact is not valid JSON Schema 2020-12.
    #[error("checked MCP {direction} schema for {tool:?} does not compile: {detail}")]
    CompileSchema {
        /// Affected tool.
        tool: VerticalTool,
        /// Input or output.
        direction: &'static str,
        /// Source-free compiler detail for server diagnostics.
        detail: String,
    },
    /// A tool definition could not be serialized.
    #[error("MCP tool definition serialization failed")]
    SerializeDefinition(#[source] serde_json::Error),
    /// A bounded registry allocation could not be reserved.
    #[error("MCP tool registry memory is unavailable")]
    MemoryUnavailable,
    /// A built-in checked public error could not be constructed.
    #[error("built-in MCP public error is invalid")]
    BuildPublicError(#[source] rootlight_mcp_contract::PublicErrorBuildError),
}

#[cfg(test)]
#[path = "tools/code_occurrences_tests.rs"]
mod code_occurrences_tests;
#[cfg(test)]
#[path = "tools/source_editorconfig_tests.rs"]
mod source_editorconfig_tests;
#[cfg(test)]
#[path = "tools/source_find_tests.rs"]
mod source_find_tests;

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use rootlight_mcp_contract::{
        NextAction,
        accounting::tool_list_payload,
        capability::{CAPABILITIES, CapabilityRule, CapabilityStatus},
    };
    use serde_json::json;
    use tokio::sync::watch;

    use super::*;
    use crate::{RequestCancellation, RequestId};

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct AnyErrorResponse {
        schema_version: String,
        error: PublicError,
    }

    #[derive(Debug, Default)]
    struct FixtureExecutor {
        calls: AtomicUsize,
    }

    impl ToolExecutor for FixtureExecutor {
        fn execute(
            &self,
            tool: VerticalTool,
            _arguments: Map<String, Value>,
            _exposure_profile: ExposureProfile,
            _cancellation: RequestCancellation,
        ) -> ToolExecutionFuture {
            self.calls.fetch_add(1, Ordering::Relaxed);
            Box::pin(async move {
                if tool == VerticalTool::RepoIndex {
                    let Value::Object(output) = json!({
                        "schema_version": "1.2",
                        "data": {
                            "repository_id": "repo1_3hhm6hhk3shhmievg6ra3yjlhp2wuv5v",
                            "operation_id": "op1_aaaaaaaaaaaaaaaaaaaaaaaaadujjxgv",
                            "semantic_operation_id": "op1_aaaaaaaaaaaaaaaaaaaaaaaaadujjxgv",
                            "accepted_plan": {
                                "scope": "repository",
                                "mode": "auto",
                                "providers": [],
                                "parent_generation": null,
                                "estimated_disk_bytes": 0
                            },
                            "state": "queued",
                            "published_generation": null,
                            "diagnostics": []
                        }
                    }) else {
                        panic!("fixture output is an object");
                    };
                    Ok(output)
                } else {
                    Ok(Map::new())
                }
            })
        }
    }

    #[derive(Debug, Clone)]
    struct StaticExecutor {
        result: Result<Map<String, Value>, ToolExecutionError>,
    }

    impl ToolExecutor for StaticExecutor {
        fn execute(
            &self,
            _tool: VerticalTool,
            _arguments: Map<String, Value>,
            _exposure_profile: ExposureProfile,
            _cancellation: RequestCancellation,
        ) -> ToolExecutionFuture {
            let result = self.result.clone();
            Box::pin(async move { result })
        }
    }

    #[derive(Debug)]
    struct CancellingExecutor {
        sender: watch::Sender<bool>,
        error: ToolExecutionError,
    }

    impl ToolExecutor for CancellingExecutor {
        fn execute(
            &self,
            _tool: VerticalTool,
            _arguments: Map<String, Value>,
            _exposure_profile: ExposureProfile,
            _cancellation: RequestCancellation,
        ) -> ToolExecutionFuture {
            let sender = self.sender.clone();
            let error = self.error.clone();
            Box::pin(async move {
                let _ = sender.send(true);
                Err(error)
            })
        }
    }

    fn cancellation() -> RequestCancellation {
        let (_sender, receiver) = watch::channel(false);
        RequestCancellation { receiver }
    }

    fn cancelled() -> RequestCancellation {
        let (_sender, receiver) = watch::channel(true);
        RequestCancellation { receiver }
    }

    fn request(method: &str, params: Value) -> OperatingRequest {
        OperatingRequest {
            id: RequestId::Number(serde_json::Number::from(1)),
            method: method.to_owned(),
            params: Some(params),
        }
    }

    fn success(response: HandlerResponse) -> Map<String, Value> {
        match response {
            HandlerResponse::Success(result) => result,
            other => panic!("expected success, got {other:?}"),
        }
    }

    fn retained_output(name: &str) -> Map<String, Value> {
        if name == "code.occurrences" {
            return code_occurrences_tests::output()
                .as_object()
                .unwrap()
                .clone();
        }
        if name == "source.editorconfig" {
            return source_editorconfig_tests::output()
                .as_object()
                .unwrap()
                .clone();
        }
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../tests/fixtures/mcp/1.0/tool-contracts.json"
        ))
        .expect("retained tool contracts are valid JSON");
        let mut output = fixture["tools"]
            .as_array()
            .expect("tool contracts contain an array")
            .iter()
            .find(|entry| entry["tool"] == name)
            .unwrap_or_else(|| panic!("retained tool contract {name} exists"))["output"]
            .as_object()
            .expect("retained output is an object")
            .clone();
        // Fixtures stay byte-faithful to 1.0; current fake executors explicitly
        // author the empty sidecar for their non-classic returned data.
        if matches!(name, "code.locate" | "source.read") {
            output
                .get_mut("data")
                .and_then(Value::as_object_mut)
                .unwrap()
                .insert("conditional_activity".into(), json!([]));
        }
        output
    }

    fn retained_input(name: &str) -> Map<String, Value> {
        if name == "code.occurrences" {
            return code_occurrences_tests::input().as_object().unwrap().clone();
        }
        if name == "source.editorconfig" {
            return source_editorconfig_tests::input()
                .as_object()
                .unwrap()
                .clone();
        }
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../tests/fixtures/mcp/1.0/tool-contracts.json"
        ))
        .expect("retained tool contracts are valid JSON");
        let mut input = fixture["tools"]
            .as_array()
            .expect("tool contracts contain an array")
            .iter()
            .find(|entry| entry["tool"] == name)
            .unwrap_or_else(|| panic!("retained tool contract {name} exists"))["input"]
            .as_object()
            .expect("retained input is an object")
            .clone();
        if name == "source.read" {
            input.insert("encoding".into(), json!("utf8_lossless_when_valid"));
        }
        input
    }

    #[derive(Debug, Default)]
    struct SourceEncodingRecordingExecutor {
        modes: std::sync::Mutex<Vec<Option<String>>>,
    }

    impl ToolExecutor for SourceEncodingRecordingExecutor {
        fn execute(
            &self,
            tool: VerticalTool,
            arguments: Map<String, Value>,
            _profile: ExposureProfile,
            _cancellation: RequestCancellation,
        ) -> ToolExecutionFuture {
            assert_eq!(tool, VerticalTool::SourceRead);
            let mode = arguments
                .get("encoding")
                .and_then(Value::as_str)
                .map(str::to_owned);
            self.modes.lock().unwrap().push(mode.clone());
            Box::pin(async move {
                let mut output = retained_output("source.read");
                if mode.as_deref() == Some("lossless_text") {
                    let data = output
                        .get_mut("data")
                        .and_then(Value::as_object_mut)
                        .unwrap();
                    let chunk = data["chunks"][0].as_object_mut().unwrap();
                    let text_bytes = chunk["content"].as_str().unwrap().len();
                    chunk.insert("encoding".into(), json!("lossless_text"));
                    chunk.insert("physical_encoding".into(), json!("utf-8"));
                    data.insert("total_text_bytes".into(), json!(text_bytes));
                }
                Ok(output)
            })
        }
    }

    #[tokio::test]
    async fn source_read_defaults_are_selected_by_exact_contract_revision() {
        let router = ToolRouter::new(
            SourceEncodingRecordingExecutor::default(),
            ExposureProfile::Developer,
        )
        .unwrap();
        for version in ["1.3", "1.2", "1.1", "1.0"] {
            let mut input = retained_input("source.read");
            input.remove("encoding");
            let response = success(
                router
                    .handle(
                        request(
                            "tools/call",
                            json!({
                                "name": "source.read", "arguments": input,
                                "_meta": {(TOOL_CONTRACT_VERSION_META_KEY): version},
                            }),
                        ),
                        cancellation(),
                    )
                    .await,
            );
            assert_eq!(response["isError"], false, "{version}");
            let output = &response["structuredContent"];
            assert_eq!(output["schema_version"], version);
            assert_eq!(
                output["data"]["chunks"][0]["encoding"],
                if version == "1.3" {
                    "lossless_text"
                } else {
                    "utf8"
                }
            );
            assert_eq!(
                output["data"].get("total_text_bytes").is_some(),
                version == "1.3"
            );
            assert_eq!(
                output["data"].get("conditional_activity").is_some(),
                matches!(version, "1.2" | "1.3")
            );
        }
        assert_eq!(
            *router.executor.modes.lock().unwrap(),
            [Some("lossless_text".into()), None, None, None]
        );
    }

    #[tokio::test]
    async fn every_retained_source_read_rejects_lossless_before_backend_work() {
        let router =
            ToolRouter::new(FixtureExecutor::default(), ExposureProfile::Developer).unwrap();
        for version in ["1.2", "1.1", "1.0"] {
            let mut input = retained_input("source.read");
            input.insert("encoding".into(), json!("lossless_text"));
            let output = success(
                router
                    .handle(
                        request(
                            "tools/call",
                            json!({
                                "name": "source.read", "arguments": input,
                                "_meta": {(TOOL_CONTRACT_VERSION_META_KEY): version},
                            }),
                        ),
                        cancellation(),
                    )
                    .await,
            );
            assert_eq!(output["isError"], true);
            assert_eq!(router.executor.calls.load(Ordering::Relaxed), 0);
        }
    }

    #[tokio::test]
    async fn lossless_source_result_preserves_physical_identity_and_exact_mirror_accounting() {
        for encoding in ["utf-16le", "utf-16be"] {
            let mut canonical = retained_output("source.read");
            canonical["data"]["chunks"][0]["content"] = json!("\u{feff}a\r\n\u{0100}\u{1f642}");
            canonical["data"]["chunks"][0]["encoding"] = json!("lossless_text");
            canonical["data"]["chunks"][0]["physical_encoding"] = json!(encoding);
            canonical["data"]["chunks"][0]["end_byte"] = json!(14);
            canonical["data"]["chunks"][0]["end_line"] = json!(2);
            canonical["data"]["chunks"][0]["source_ref"]["span"]["end_byte"] = json!(14);
            canonical["data"]["chunks"][0]["source_ref"]["line_hint"]["end_line"] = json!(2);
            canonical["data"]["total_source_bytes"] = json!(14);
            canonical["data"]["total_text_bytes"] = json!(12);
            canonical["usage"]["source_bytes"] = json!(14);
            let mut input = retained_input("source.read");
            input.remove("encoding");
            input["references"][0]["source_ref"] =
                canonical["data"]["chunks"][0]["source_ref"].clone();
            let router = ToolRouter::new(
                StaticExecutor {
                    result: Ok(canonical.clone()),
                },
                ExposureProfile::Developer,
            )
            .unwrap();
            let result = success(
                router
                    .handle(
                        request(
                            "tools/call",
                            json!({"name": "source.read", "arguments": input.clone()}),
                        ),
                        cancellation(),
                    )
                    .await,
            );
            assert_eq!(result["isError"], false);
            let output = &result["structuredContent"];
            assert_eq!(output["schema_version"], "1.4");
            assert_eq!(output["data"]["total_source_bytes"], 14);
            assert_eq!(output["data"]["total_text_bytes"], 12);
            assert_eq!(
                output["data"]["chunks"][0]["source_ref"],
                input["references"][0]["source_ref"]
            );
            assert_eq!(output["data"]["chunks"][0]["physical_encoding"], encoding);
            assert!(output["data"]["chunks"][0].get("exact_content").is_none());
            assert_eq!(
                output["usage"]["json_bytes"],
                json!(serde_json::to_vec(output).unwrap().len())
            );
            let mirror: Value =
                serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap();
            assert_eq!(&mirror, output);
            for field in ["total_source_bytes", "total_text_bytes"] {
                let mut invalid = canonical.clone();
                invalid["data"][field] = json!(11);
                let router = ToolRouter::new(
                    StaticExecutor {
                        result: Ok(invalid),
                    },
                    ExposureProfile::Developer,
                )
                .unwrap();
                assert!(matches!(
                    router
                        .handle(
                            request(
                                "tools/call",
                                json!({"name": "source.read", "arguments": input.clone()})
                            ),
                            cancellation()
                        )
                        .await,
                    HandlerResponse::Error {
                        code: INTERNAL_ERROR,
                        ..
                    }
                ));
            }
        }
    }

    fn independently_recount_usage(output: &mut Value) {
        for _ in 0..16 {
            let bytes = serde_json::to_vec(&*output).unwrap().len();
            let tokens = rootlight_mcp_contract::accounting::estimate_tokens(bytes);
            if output["usage"]["json_bytes"] == json!(bytes)
                && output["usage"]["estimated_tokens"] == json!(tokens)
            {
                return;
            }
            output["usage"]["json_bytes"] = json!(bytes);
            output["usage"]["estimated_tokens"] = json!(tokens);
        }
        panic!("authored fixture accounting converges");
    }

    fn vertical_tool(name: &str) -> VerticalTool {
        VerticalTool::ALL
            .into_iter()
            .find(|tool| tool.name() == name)
            .unwrap_or_else(|| panic!("vertical tool {name} exists"))
    }

    fn dereference_schema(root: &Value, schema: &Value) -> Value {
        let mut resolved = schema.clone();
        while let Some(reference) = resolved.get("$ref").and_then(Value::as_str) {
            let pointer = reference
                .strip_prefix('#')
                .unwrap_or_else(|| panic!("generated schema reference is local: {reference}"));
            resolved = root
                .pointer(pointer)
                .unwrap_or_else(|| panic!("generated schema reference exists: {reference}"))
                .clone();
        }
        resolved
    }

    fn schema_property(root: &Value, schema: &Value, name: &str) -> Option<Value> {
        let resolved = dereference_schema(root, schema);
        if let Some(property) = resolved
            .get("properties")
            .and_then(|properties| properties.get(name))
        {
            return Some(property.clone());
        }
        for keyword in ["anyOf", "oneOf", "allOf"] {
            if let Some(variants) = resolved.get(keyword).and_then(Value::as_array) {
                for variant in variants {
                    if let Some(property) = schema_property(root, variant, name) {
                        return Some(property);
                    }
                }
            }
        }
        None
    }

    fn schema_array_items(root: &Value, schema: &Value) -> Option<Value> {
        let resolved = dereference_schema(root, schema);
        if let Some(items) = resolved.get("items") {
            return Some(items.clone());
        }
        for keyword in ["anyOf", "oneOf", "allOf"] {
            if let Some(variants) = resolved.get(keyword).and_then(Value::as_array) {
                for variant in variants {
                    if let Some(items) = schema_array_items(root, variant) {
                        return Some(items);
                    }
                }
            }
        }
        None
    }

    fn split_capability_path(path: &str) -> Vec<(&str, bool)> {
        path.split('.')
            .map(|segment| {
                segment
                    .strip_suffix("[]")
                    .map_or((segment, false), |name| (name, true))
            })
            .collect()
    }

    fn schema_at_capability_path(root: &Value, path: &str) -> Option<Value> {
        let mut schema = root.clone();
        for (name, array_item) in split_capability_path(path) {
            schema = schema_property(root, &schema, name)?;
            if array_item {
                schema = schema_array_items(root, &schema)?;
            }
        }
        Some(schema)
    }

    fn sample_string(schema: &Value) -> String {
        let pattern = schema.get("pattern").and_then(Value::as_str).unwrap_or("");
        if pattern.starts_with("^repo1_") {
            return "repo1_3hhm6hhk3shhmievg6ra3yjlhp2wuv5v".to_owned();
        }
        if pattern.starts_with("^gen1_") {
            return "gen1_is6sduoy6mt3wwxnzuibgq6rb6zs2jtal4aj2by".to_owned();
        }
        if pattern.starts_with("^sym1_") {
            return "sym1_cecigxytq5fdpxizkjlxeqzrbmtnd2odobb4eey".to_owned();
        }
        if pattern.starts_with("^file1_") {
            return "file1_cukrkfivcukrkfivcukrkfivcukrkfivpyrmidq".to_owned();
        }
        if pattern.starts_with("^op1_") {
            return "op1_aaaaaaaaaaaaaaaaaaaaaaaaadujjxgv".to_owned();
        }
        let minimum = schema.get("minLength").and_then(Value::as_u64).unwrap_or(1);
        "x".repeat(usize::try_from(minimum.max(1)).expect("schema string bound fits usize"))
    }

    fn sample_schema_values(root: &Value, schema: &Value) -> Vec<Value> {
        let resolved = dereference_schema(root, schema);
        if let Some(constant) = resolved.get("const") {
            return vec![constant.clone()];
        }
        if let Some(values) = resolved.get("enum").and_then(Value::as_array) {
            return values.clone();
        }
        for keyword in ["anyOf", "oneOf"] {
            if let Some(variants) = resolved.get(keyword).and_then(Value::as_array) {
                return variants
                    .iter()
                    .flat_map(|variant| sample_schema_values(root, variant))
                    .collect();
            }
        }
        let sample = match resolved.get("type").and_then(Value::as_str) {
            Some("object") => {
                let mut object = Map::new();
                if let Some(required) = resolved.get("required").and_then(Value::as_array) {
                    for name in required.iter().filter_map(Value::as_str) {
                        let property = resolved
                            .get("properties")
                            .and_then(|properties| properties.get(name))
                            .unwrap_or_else(|| panic!("required generated property {name} exists"));
                        object.insert(name.to_owned(), sample_schema_value(root, property));
                    }
                }
                Value::Object(object)
            }
            Some("array") => {
                let count = resolved
                    .get("minItems")
                    .and_then(Value::as_u64)
                    .unwrap_or(0)
                    .max(1);
                let Some(items) = resolved.get("items") else {
                    return vec![Value::Array(Vec::new())];
                };
                Value::Array(
                    (0..count)
                        .map(|_| sample_schema_value(root, items))
                        .collect(),
                )
            }
            Some("boolean") => Value::Bool(false),
            Some("integer") => {
                Value::from(resolved.get("minimum").and_then(Value::as_i64).unwrap_or(0))
            }
            Some("number") => resolved
                .get("minimum")
                .cloned()
                .unwrap_or_else(|| Value::from(0)),
            Some("null") => Value::Null,
            Some("string") => Value::String(sample_string(&resolved)),
            other => panic!("generated schema has a sampleable type: {other:?}"),
        };
        vec![sample]
    }

    fn sample_schema_value(root: &Value, schema: &Value) -> Value {
        sample_schema_values(root, schema)
            .into_iter()
            .next()
            .expect("generated schema has a sample value")
    }

    fn force_schema_path(
        root: &Value,
        schema: &Value,
        path: &[(&str, bool)],
        leaf: &Value,
    ) -> Option<Value> {
        if path.is_empty() {
            return Some(leaf.clone());
        }
        let resolved = dereference_schema(root, schema);
        for keyword in ["anyOf", "oneOf"] {
            if let Some(variants) = resolved.get(keyword).and_then(Value::as_array) {
                for variant in variants {
                    if let Some(value) = force_schema_path(root, variant, path, leaf) {
                        return Some(value);
                    }
                }
                return None;
            }
        }
        let (name, array_item) = path[0];
        let property = resolved
            .get("properties")
            .and_then(|properties| properties.get(name))?;
        let forced = if array_item {
            let items = schema_array_items(root, property)?;
            Value::Array(vec![force_schema_path(root, &items, &path[1..], leaf)?])
        } else {
            force_schema_path(root, property, &path[1..], leaf)?
        };
        let mut object = match sample_schema_value(root, &resolved) {
            Value::Object(object) => object,
            _ => return None,
        };
        object.insert(name.to_owned(), forced);
        Some(Value::Object(object))
    }

    fn rule_value(value: &str) -> Value {
        serde_json::from_str(value).unwrap_or_else(|_| Value::String(value.to_owned()))
    }

    fn admitted_retained_input(
        capability: &ToolCapability,
        tool: VerticalTool,
        contract: &ToolContract,
        schema: &Value,
    ) -> Map<String, Value> {
        let mut input = retained_input(capability.tool.name());
        loop {
            let value = Value::Object(input.clone());
            match validate_capability_input(tool, &value, CapabilityBindingPolicy::Materialized) {
                Ok(()) => return input,
                Err(error) => {
                    if let Some(implemented) = capability.rules.iter().find(|rule| {
                        rule.path == error.registry_path()
                            && rule.value.is_some()
                            && rule.status == CapabilityStatus::Implemented
                    }) {
                        let path = split_capability_path(implemented.path);
                        let (top_level, _) = *path.first().expect("implemented path is non-empty");
                        let Value::Object(forced) = force_schema_path(
                            schema,
                            schema,
                            &path,
                            &rule_value(
                                implemented
                                    .value
                                    .expect("implemented value rule has a value"),
                            ),
                        )
                        .expect("implemented registry value exists in the generated schema") else {
                            panic!("implemented path builds an input object");
                        };
                        input.insert(
                            top_level.to_owned(),
                            forced
                                .get(top_level)
                                .expect("forced input contains its top-level field")
                                .clone(),
                        );
                        continue;
                    }
                    let top_level = error
                        .instance_path()
                        .split('.')
                        .next()
                        .expect("capability instance path is non-empty");
                    assert!(
                        input.remove(top_level).is_some(),
                        "{} retained input cannot remove restricted path {}",
                        capability.tool.name(),
                        error.instance_path()
                    );
                    assert!(
                        contract
                            .input_validator
                            .is_valid(&Value::Object(input.clone())),
                        "{} retained input requires restricted path {}",
                        capability.tool.name(),
                        error.instance_path()
                    );
                }
            }
        }
    }

    fn generated_rule_input(
        capability: &ToolCapability,
        rule: &CapabilityRule,
        tool: VerticalTool,
        schema: &Value,
    ) -> Option<(Map<String, Value>, CapabilityAdmissionError)> {
        let leaf_schema = schema_at_capability_path(schema, rule.path)?;
        let candidates = rule.value.map_or_else(
            || sample_schema_values(schema, &leaf_schema),
            |value| vec![rule_value(value)],
        );
        let path = split_capability_path(rule.path);
        let (top_name, top_array_item) = *path.first()?;
        let top_schema = schema_property(schema, schema, top_name)?;
        let contract = ToolContract::compile(tool).expect("generated tool contract compiles");

        for candidate in candidates {
            let top_value = if top_array_item {
                let items = schema_array_items(schema, &top_schema)?;
                Value::Array(vec![force_schema_path(
                    schema,
                    &items,
                    &path[1..],
                    &candidate,
                )?])
            } else {
                force_schema_path(schema, &top_schema, &path[1..], &candidate)?
            };
            let mut input = admitted_retained_input(capability, tool, &contract, schema);
            input.insert(top_name.to_owned(), top_value);
            if capability.tool == McpTool::ArchitectureCycles
                && top_name == "projection"
                && rule.path != "projection.level"
            {
                input
                    .get_mut("projection")
                    .and_then(Value::as_object_mut)
                    .expect("generated cycle projection is an object")
                    .insert("level".to_owned(), json!("symbol"));
            }
            if capability.tool == McpTool::RepoIndex && top_name == "repository_id" {
                input.remove("root");
            }
            let value = Value::Object(input.clone());
            if !contract.input_validator.is_valid(&value) {
                continue;
            }
            let Ok(()) =
                validate_capability_input(tool, &value, CapabilityBindingPolicy::Materialized)
            else {
                let error =
                    validate_capability_input(tool, &value, CapabilityBindingPolicy::Materialized)
                        .expect_err("restricted generated case is rejected");
                return Some((input, error));
            };
        }
        None
    }

    #[test]
    fn capability_traversal_reports_the_first_path_deterministically() {
        let mut query_first = Map::new();
        query_first.insert("coverage_detail".to_owned(), json!("project"));
        query_first.insert("require_freshness".to_owned(), json!("structural"));
        query_first.insert(
            "repository".to_owned(),
            serde_json::to_value(selector()).expect("fixture selector serializes"),
        );
        let mut states_first = Map::new();
        states_first.insert("require_freshness".to_owned(), json!("structural"));
        states_first.insert(
            "repository".to_owned(),
            serde_json::to_value(selector()).expect("fixture selector serializes"),
        );
        states_first.insert("coverage_detail".to_owned(), json!("project"));

        let first = validate_capability_input(
            VerticalTool::RepoStatus,
            &Value::Object(query_first),
            CapabilityBindingPolicy::Materialized,
        )
        .expect_err("unsupported project coverage projection is rejected");
        let second = validate_capability_input(
            VerticalTool::RepoStatus,
            &Value::Object(states_first),
            CapabilityBindingPolicy::Materialized,
        )
        .expect_err("unsupported projection is rejected regardless of insertion order");

        assert_eq!(first, second);
        assert_eq!(first.registry_path(), "coverage_detail");
        assert_eq!(first.instance_path(), "coverage_detail");
        assert_eq!(first.reason(), CapabilityRejectionReason::UnsupportedValue);
        assert_eq!(first.code(), ErrorCode::UnsupportedCapability);
    }

    #[test]
    fn capability_traversal_admits_an_explicit_empty_batch_budget() {
        validate_capability_input(
            VerticalTool::QueryBatch,
            &json!({"budget": {}}),
            CapabilityBindingPolicy::Materialized,
        )
        .expect("an explicit empty budget selects the server-bounded defaults");
    }

    #[test]
    fn capability_traversal_prefers_specific_values_over_ancestors() {
        validate_capability_input(
            VerticalTool::QueryBatch,
            &json!({
                "generation": "active",
                "operations": [{
                    "local_budget": {"timeout_ms": 50}
                }]
            }),
            CapabilityBindingPolicy::Materialized,
        )
        .expect("implemented values and descendants override limited ancestors");

        let error = validate_capability_input(
            VerticalTool::RepoStatus,
            &json!({"response_profile": "standard"}),
            CapabilityBindingPolicy::Materialized,
        )
        .expect_err("the restricted status representation is rejected");
        assert_eq!(error.code(), ErrorCode::UnsupportedCapability);
        assert_eq!(error.registry_path(), "response_profile");
        assert_eq!(error.instance_path(), "response_profile");
        assert_eq!(error.reason(), CapabilityRejectionReason::UnsupportedValue);
    }

    #[test]
    fn unresolved_bindings_fail_closed_only_for_restricted_targets() {
        let binding = json!({"$from": "find", "source": "source_ref", "index": 0});
        let error = validate_capability_input(
            VerticalTool::RepoStatus,
            &json!({"response_profile": binding}),
            CapabilityBindingPolicy::RejectUnprovenRestrictedBindings,
        )
        .expect_err("a binding cannot prove that it avoids restricted profile values");
        assert_eq!(error.registry_path(), "response_profile");
        assert_eq!(error.instance_path(), "response_profile");
        assert_eq!(
            error.reason(),
            CapabilityRejectionReason::UnprovenBoundValue
        );

        validate_capability_input(
            VerticalTool::SourceRead,
            &json!({
                "references": [{
                    "source_ref": {
                        "$from": "find",
                        "source": "source_ref",
                        "index": 0
                    }
                }]
            }),
            CapabilityBindingPolicy::RejectUnprovenRestrictedBindings,
        )
        .expect("an unrestricted binding remains eligible for materialization");
    }

    #[test]
    fn unresolved_binding_over_an_implemented_exception_is_unproven() {
        const RULES: &[CapabilityRule] = &[
            CapabilityRule {
                path: "selector",
                value: None,
                status: CapabilityStatus::UnsupportedStableError,
                error_code: Some(ErrorCode::UnsupportedCapability),
                summary: "fixture field is restricted",
            },
            CapabilityRule {
                path: "selector",
                value: Some("active"),
                status: CapabilityStatus::Implemented,
                error_code: None,
                summary: "fixture value is implemented",
            },
        ];
        let capability = ToolCapability {
            rules: RULES,
            ..*capability_for(McpTool::QueryBatch)
        };
        let binding = json!({"$from": "find", "source": "symbol_id", "index": 0});
        let current = PendingCapabilityValue {
            value: &binding,
            registry_path: "selector".to_owned(),
            instance_path: "selector".to_owned(),
        };

        let error = validate_unresolved_binding(&capability, &current)
            .expect_err("the binding cannot prove it selects the implemented exception");
        assert_eq!(
            error.reason(),
            CapabilityRejectionReason::UnprovenBoundValue
        );
    }

    #[test]
    fn materialized_policy_rejects_an_unresolved_binding_object() {
        let error = validate_capability_input(
            VerticalTool::SourceRead,
            &json!({
                "references": [{
                    "source_ref": {
                        "$from": "find",
                        "source": "source_ref",
                        "index": 0
                    }
                }]
            }),
            CapabilityBindingPolicy::Materialized,
        )
        .expect_err("materialized validation cannot accept a binding placeholder");

        assert_eq!(error.code(), ErrorCode::BindingInvalid);
        assert_eq!(error.registry_path(), "references[].source_ref");
        assert_eq!(error.instance_path(), "references.0.source_ref");
        assert_eq!(error.reason(), CapabilityRejectionReason::UnresolvedBinding);
    }

    #[test]
    #[should_panic(expected = "unsupported capability rules declare a stable error code")]
    fn unsupported_rule_without_error_code_violates_the_registry_invariant() {
        let current = PendingCapabilityValue {
            value: &Value::Null,
            registry_path: "fixture".to_owned(),
            instance_path: "fixture".to_owned(),
        };

        let _ = capability_rejection(
            &current,
            CapabilityStatus::UnsupportedStableError,
            None,
            false,
        );
    }

    #[test]
    fn capability_values_use_canonical_scalar_spellings() {
        assert_eq!(
            canonical_capability_value(&json!("active")).as_deref(),
            Some("active")
        );
        assert_eq!(
            canonical_capability_value(&Value::Bool(true)).as_deref(),
            Some("true")
        );
        assert_eq!(
            canonical_capability_value(&json!(42.5)).as_deref(),
            Some("42.5")
        );
        assert_eq!(
            canonical_capability_value(&Value::Null).as_deref(),
            Some("null")
        );
        assert_eq!(canonical_capability_value(&json!([])), None);
        assert_eq!(canonical_capability_value(&json!({})), None);
    }

    #[test]
    fn capability_rejection_builds_bounded_field_details() {
        let error = validate_capability_input(
            VerticalTool::RepoStatus,
            &json!({"response_profile": "standard"}),
            CapabilityBindingPolicy::Materialized,
        )
        .expect_err("the restricted value is rejected")
        .to_public_error(Some("operations.3.arguments"))
        .expect("generated capability paths fit public diagnostic bounds");

        assert_eq!(error.code(), ErrorCode::UnsupportedCapability);
        assert_eq!(
            error
                .details()
                .get(&DetailKey::parse("field_path").expect("static detail key is valid")),
            Some(&PublicValue::Label(
                SafeLabel::parse("operations.3.arguments.response_profile")
                    .expect("fixture path is valid")
            ))
        );
        assert_eq!(
            error
                .details()
                .get(&DetailKey::parse("capability_reason").expect("static detail key is valid")),
            Some(&PublicValue::Label(
                SafeLabel::parse("unsupported_value").expect("fixture reason is valid")
            ))
        );
        assert_eq!(
            error.next_actions(),
            &[NextAction::CorrectField {
                field: DetailKey::parse("arguments").expect("static detail key is valid")
            }]
        );
    }

    #[tokio::test]
    async fn generated_restricted_rules_reject_direct_calls_without_execution() {
        let router = ToolRouter::new(FixtureExecutor::default(), ExposureProfile::Developer)
            .expect("registry compiles");
        let materialized_validator =
            MaterializedToolValidator::compile().expect("checked contracts compile once");
        let field_key = DetailKey::parse("field_path").expect("static detail key is valid");
        let reason_key = DetailKey::parse("capability_reason").expect("static detail key is valid");
        let mut declared = 0usize;
        let mut covered = 0usize;
        let mut exclusions = Vec::new();

        for capability in &CAPABILITIES {
            let tool = vertical_tool(capability.tool.name());
            let schema: Value =
                serde_json::from_str(tool.input_schema_json()).expect("input schema is valid JSON");
            for rule in capability.rules.iter().filter(|rule| {
                matches!(
                    rule.status,
                    CapabilityStatus::UnsupportedStableError | CapabilityStatus::Blocked
                )
            }) {
                declared += 1;
                assert!(
                    schema_at_capability_path(&schema, rule.path).is_some(),
                    "{} capability path {} exists in its generated schema",
                    capability.tool.name(),
                    rule.path
                );
                let Some((arguments, admission)) =
                    generated_rule_input(capability, rule, tool, &schema)
                else {
                    exclusions.push(format!(
                        "{}:{}={}",
                        capability.tool.name(),
                        rule.path,
                        rule.value.unwrap_or("*")
                    ));
                    continue;
                };
                let expected_code = match rule.status {
                    CapabilityStatus::UnsupportedStableError => rule
                        .error_code
                        .expect("unsupported rule declares a stable code"),
                    CapabilityStatus::Blocked => ErrorCode::UnsupportedCapability,
                    CapabilityStatus::Implemented | CapabilityStatus::FallbackLimited => {
                        unreachable!("test filters to rejected rules")
                    }
                };
                let expected_reason = match (rule.status, rule.value) {
                    (CapabilityStatus::UnsupportedStableError, Some(_)) => {
                        CapabilityRejectionReason::UnsupportedValue
                    }
                    (CapabilityStatus::UnsupportedStableError, None) => {
                        CapabilityRejectionReason::UnsupportedField
                    }
                    (CapabilityStatus::Blocked, _) => CapabilityRejectionReason::BlockedField,
                    (CapabilityStatus::Implemented | CapabilityStatus::FallbackLimited, _) => {
                        unreachable!("test filters to rejected rules")
                    }
                };
                assert_eq!(
                    admission.code(),
                    expected_code,
                    "{}:{} resolved to the wrong code",
                    capability.tool.name(),
                    rule.path
                );
                assert_eq!(
                    admission.reason(),
                    expected_reason,
                    "{}:{} resolved to the wrong reason",
                    capability.tool.name(),
                    rule.path
                );
                let resolves_through_rule = admission.registry_path() == rule.path
                    || admission
                        .registry_path()
                        .strip_prefix(rule.path)
                        .is_some_and(|suffix| suffix.starts_with('.') || suffix.starts_with("[]"));
                let co_required_source_selector = capability.tool == McpTool::SourceRead
                    && matches!(
                        rule.path,
                        "references[].file_id" | "references[].start_byte"
                    )
                    && admission.registry_path() == "references[].end_byte";
                assert!(
                    resolves_through_rule || co_required_source_selector,
                    "{}:{} resolved through unrelated registry path {}",
                    capability.tool.name(),
                    rule.path,
                    admission.registry_path()
                );
                if co_required_source_selector {
                    let reference = arguments
                        .get("references")
                        .and_then(Value::as_array)
                        .and_then(|references| references.first())
                        .and_then(Value::as_object)
                        .expect("generated source selector contains one reference");
                    assert!(
                        ["file_id", "start_byte", "end_byte"]
                            .into_iter()
                            .all(|field| reference.contains_key(field)),
                        "{}:{} structural exclusion must exercise the complete source selector",
                        capability.tool.name(),
                        rule.path
                    );
                    let contract =
                        ToolContract::compile(tool).expect("generated tool contract compiles");
                    assert!(
                        contract
                            .input_validator
                            .is_valid(&Value::Object(arguments.clone())),
                        "{}:{} structural exclusion must remain schema-valid",
                        capability.tool.name(),
                        rule.path
                    );
                    for required_field in ["file_id", "start_byte", "end_byte"] {
                        let mut incomplete = arguments.clone();
                        incomplete
                            .get_mut("references")
                            .and_then(Value::as_array_mut)
                            .and_then(|references| references.first_mut())
                            .and_then(Value::as_object_mut)
                            .expect("generated source selector contains one reference")
                            .remove(required_field);
                        assert!(
                            !contract
                                .input_validator
                                .is_valid(&Value::Object(incomplete)),
                            "{}:{} source selector must require {required_field}",
                            capability.tool.name(),
                            rule.path
                        );
                    }
                    assert_eq!(admission.registry_path(), "references[].end_byte");
                    assert_eq!(admission.instance_path(), "references.0.end_byte");
                }

                let calls_before = router.executor.calls.load(Ordering::Relaxed);
                let response = router
                    .handle(
                        request(
                            "tools/call",
                            json!({
                                "name": capability.tool.name(),
                                "arguments": arguments.clone()
                            }),
                        ),
                        cancellation(),
                    )
                    .await;
                let result = success(response);
                let direct: AnyErrorResponse =
                    serde_json::from_value(result["structuredContent"].clone())
                        .expect("capability rejection uses the checked error contract");
                assert_eq!(
                    direct.error.code(),
                    expected_code,
                    "{}:{}={}",
                    capability.tool.name(),
                    rule.path,
                    rule.value.unwrap_or("*")
                );
                assert_eq!(
                    direct.error.details().get(&field_key),
                    Some(&PublicValue::Label(
                        SafeLabel::parse(admission.instance_path())
                            .expect("generated instance path is a safe label")
                    ))
                );
                assert_eq!(
                    direct.error.details().get(&reason_key),
                    Some(&PublicValue::Label(
                        SafeLabel::parse(expected_reason.public_name())
                            .expect("stable reason is a safe label")
                    ))
                );
                let materialized = materialized_validator
                    .validate(tool, &arguments, ExposureProfile::Developer)
                    .expect_err("materialized request shares capability admission");
                let MaterializedInputError::Public(materialized) = materialized else {
                    panic!("capability rejection must remain a checked public error");
                };
                assert_eq!(
                    *materialized,
                    direct.error,
                    "{}:{} materialized admission diverged from the direct router",
                    capability.tool.name(),
                    rule.path
                );
                assert_eq!(
                    router.executor.calls.load(Ordering::Relaxed),
                    calls_before,
                    "{}:{} reached the executor",
                    capability.tool.name(),
                    rule.path
                );
                if co_required_source_selector {
                    exclusions.push(format!(
                        "{}:{}=*:co_required_selector",
                        capability.tool.name(),
                        rule.path
                    ));
                } else {
                    covered += 1;
                }
            }
        }

        assert!(
            exclusions.is_empty(),
            "review any new generated-rule exclusion: {exclusions:?}"
        );
        assert_eq!((declared, covered, exclusions.len()), (48, 48, 0));
    }

    #[tokio::test]
    async fn every_tool_rejects_malformed_and_unknown_fields_without_execution() {
        let router = ToolRouter::new(FixtureExecutor::default(), ExposureProfile::Developer)
            .expect("registry compiles");

        for capability in &CAPABILITIES {
            let tool = vertical_tool(capability.tool.name());
            let contract = ToolContract::compile(tool).expect("generated tool contract compiles");
            let current_error = json!({
                "schema_version": ContractSelection::Current.error_schema_version(tool),
                "error": router.invalid_arguments.clone(),
            });
            assert!(
                contract
                    .output_validator(ContractSelection::Current)
                    .is_valid(&current_error),
                "{} current schema rejects the shared checked error",
                capability.tool.name()
            );
            assert!(
                typed_selected_error_output_is_valid(
                    tool,
                    ContractSelection::Current,
                    &current_error,
                ),
                "{} current type rejects the shared checked error",
                capability.tool.name()
            );
            let retained = if tool == VerticalTool::SourceFind {
                source_find_tests::input("abc").as_object().unwrap().clone()
            } else {
                retained_input(capability.tool.name())
            };
            let mut cases = Vec::with_capacity(2);

            let mut unknown = retained.clone();
            unknown.insert("unknown_field".to_owned(), Value::Bool(true));
            cases.push(("unknown", unknown));

            let mut malformed = retained;
            if let Some(name) = malformed.keys().next().cloned() {
                malformed.insert(name, Value::Null);
            } else {
                malformed.insert("max_results".to_owned(), Value::Null);
            }
            cases.push(("malformed", malformed));

            for (label, arguments) in cases {
                assert!(
                    !contract
                        .input_validator
                        .is_valid(&Value::Object(arguments.clone())),
                    "{} {label} fixture must fail the generated schema",
                    capability.tool.name()
                );
                let calls_before = router.executor.calls.load(Ordering::Relaxed);
                let response = router
                    .handle(
                        request(
                            "tools/call",
                            json!({
                                "name": capability.tool.name(),
                                "arguments": arguments
                            }),
                        ),
                        cancellation(),
                    )
                    .await;
                let result = match response {
                    HandlerResponse::Success(result) => result,
                    other => panic!(
                        "{} {label} expected a checked schema rejection, got {other:?}",
                        capability.tool.name()
                    ),
                };
                let error: AnyErrorResponse =
                    serde_json::from_value(result["structuredContent"].clone())
                        .expect("schema rejection uses the checked error contract");
                assert_eq!(
                    error.error.code(),
                    ErrorCode::InvalidArgument,
                    "{} {label} input used the wrong code",
                    capability.tool.name()
                );
                assert_eq!(
                    router.executor.calls.load(Ordering::Relaxed),
                    calls_before,
                    "{} {label} input reached the executor",
                    capability.tool.name()
                );
            }
        }
    }

    #[tokio::test]
    async fn locate_mode_combinations_match_direct_and_materialized_admission() {
        for mode in ["exact", "lexical"] {
            validate_capability_input(
                VerticalTool::CodeLocate,
                &json!({"search_modes": [mode]}),
                CapabilityBindingPolicy::Materialized,
            )
            .unwrap_or_else(|error| panic!("single {mode} mode remains admitted: {error:?}"));
        }

        let mut arguments = retained_input("code.locate");
        arguments.insert("search_modes".to_owned(), json!(["exact", "lexical"]));
        let router = ToolRouter::new(FixtureExecutor::default(), ExposureProfile::Developer)
            .expect("registry compiles");
        let response = router
            .handle(
                request(
                    "tools/call",
                    json!({"name": "code.locate", "arguments": arguments}),
                ),
                cancellation(),
            )
            .await;
        let result = success(response);
        let direct: AnyErrorResponse = serde_json::from_value(result["structuredContent"].clone())
            .expect("combination rejection uses the checked error contract");
        assert_eq!(direct.error.code(), ErrorCode::UnsupportedCapability);
        assert_eq!(
            direct
                .error
                .details()
                .get(&DetailKey::parse("field_path").expect("static detail key is valid")),
            Some(&PublicValue::Label(
                SafeLabel::parse("search_modes").expect("static field path is valid")
            ))
        );
        assert_eq!(
            direct
                .error
                .details()
                .get(&DetailKey::parse("capability_reason").expect("static detail key is valid")),
            Some(&PublicValue::Label(
                SafeLabel::parse("unsupported_combination")
                    .expect("static capability reason is valid")
            ))
        );
        assert_eq!(router.executor.calls.load(Ordering::Relaxed), 0);

        let validator =
            MaterializedToolValidator::compile().expect("checked contracts compile once");
        let materialized_arguments = Map::from_iter([
            (
                "repository".to_owned(),
                json!({"repository_id": "repo1_3hhm6hhk3shhmievg6ra3yjlhp2wuv5v"}),
            ),
            ("query".to_owned(), json!("fixture")),
            ("search_modes".to_owned(), json!(["exact", "lexical"])),
        ]);
        let MaterializedInputError::Public(materialized) = validator
            .validate(
                VerticalTool::CodeLocate,
                &materialized_arguments,
                ExposureProfile::Developer,
            )
            .expect_err("materialized mode combination is rejected")
        else {
            panic!("materialized combination must retain the capability error");
        };
        assert_eq!(*materialized, direct.error);
    }

    fn checked_not_found() -> PublicError {
        PublicError::builder(ErrorCode::NotFound, "requested entity was not found")
            .build()
            .expect("test public error is checked")
    }

    #[tokio::test]
    async fn tools_list_is_fixed_strict_and_truthfully_annotated() {
        let router = ToolRouter::new(FixtureExecutor::default(), ExposureProfile::Developer)
            .expect("registry compiles");
        assert_eq!(router.capabilities(), HandlerCapabilities::tools());

        let response = router
            .handle(request("tools/list", json!({})), cancellation())
            .await;
        let result = success(response);
        assert!(
            serde_json::to_vec(&result)
                .expect("tool catalog serializes")
                .len()
                < crate::DEFAULT_MAX_RESPONSE_BYTES
        );
        let tools = result["tools"].as_array().expect("tools is an array");
        assert_eq!(tools.len(), VerticalTool::ALL.len());
        assert_eq!(tools[0]["name"], "repo.index");
        assert_eq!(tools[16]["name"], "source.read");
        for tool in tools {
            assert_eq!(tool["inputSchema"]["type"], "object");
            assert_eq!(tool["outputSchema"]["type"], "object");
            assert_eq!(tool["annotations"]["openWorldHint"], false);
            assert_eq!(tool["annotations"]["destructiveHint"], false);
            assert_eq!(tool["execution"]["taskSupport"], "forbidden");
            let metadata = &tool["_meta"][DISCOVERY_METADATA_KEY];
            let capability = CAPABILITIES
                .iter()
                .find(|capability| tool["name"] == capability.tool.name())
                .expect("listed tool has a capability entry");
            assert_eq!(
                metadata["contractVersion"],
                capability.tool.contract_version()
            );
            assert_eq!(tool["title"], capability.tool.title());
            assert_eq!(tool["description"], capability.tool.description());
            assert_eq!(
                tool["annotations"]["readOnlyHint"],
                capability.tool.read_only()
            );
            assert_eq!(
                tool["annotations"]["destructiveHint"],
                capability.tool.destructive()
            );
            assert_eq!(
                tool["annotations"]["idempotentHint"],
                capability.tool.idempotent()
            );
            assert_eq!(metadata["status"], capability.status.name());
            assert!(
                metadata["profiles"]
                    .as_array()
                    .is_some_and(|profiles| !profiles.is_empty())
            );
            assert!(metadata["inputShapeHash"].as_str().is_some());
        }
        assert_eq!(tools[0]["annotations"]["readOnlyHint"], false);
        assert_eq!(tools[0]["annotations"]["idempotentHint"], false);
        assert_eq!(
            tools[0]["_meta"][DISCOVERY_METADATA_KEY]["lifecycle"],
            json!({
                "version": "1.0",
                "updateByRepositoryId": false,
                "acceptedModes": ["auto", "structural", "deep"],
                "scope": "whole_repository",
                "synchronousTerminal": true,
                "maxWaitMs": 30_000,
                "detached": true,
                "publicIdempotency": "none",
                "internalOperationRetry": true,
                "statePersistence": "durable",
                "restartBehavior": "status_and_generation_recovered",
                "publication": "durable_atomic_on_terminal_success"
            })
        );
        assert_eq!(tools[2]["annotations"]["readOnlyHint"], true);
        let operation_status = tools
            .iter()
            .find(|tool| tool["name"] == "operation.status")
            .expect("operation.status is listed");
        assert_eq!(
            operation_status["annotations"]["readOnlyHint"], false,
            "operation.status can cancel and must not be advertised as read-only"
        );
        assert_eq!(operation_status["annotations"]["idempotentHint"], true);
        let repo_list = tools
            .iter()
            .find(|tool| tool["name"] == "repo.list")
            .expect("repo.list is listed");
        assert_eq!(
            repo_list["_meta"][DISCOVERY_METADATA_KEY]["pagination"],
            "authenticated_cursor"
        );
        let expected_pagination = [
            ("repo.index", "not_applicable"),
            ("operation.status", "bounded_complete"),
            ("repo.list", "authenticated_cursor"),
            ("repo.status", "bounded_complete"),
            ("code.locate", "authenticated_cursor"),
            ("symbol.explain", "explicit_truncation"),
            ("symbol.relationships", "authenticated_cursor"),
            ("flow.trace", "explicit_truncation"),
            ("change.impact", "explicit_truncation"),
            ("tests.select", "explicit_truncation"),
            ("architecture.overview", "explicit_truncation"),
            ("architecture.cycles", "explicit_truncation"),
            ("code.dead", "explicit_truncation"),
            ("context.pack", "authenticated_cursor"),
            ("query.advanced", "authenticated_cursor"),
            ("query.batch", "child_continuations"),
            ("history.compare", "explicit_truncation"),
            ("plan.change", "explicit_truncation"),
            ("source.read", "explicit_truncation"),
        ];
        for (name, semantics) in expected_pagination {
            let tool = tools
                .iter()
                .find(|tool| tool["name"] == name)
                .expect("every catalog tool is listed");
            assert_eq!(
                tool["_meta"][DISCOVERY_METADATA_KEY]["pagination"], semantics,
                "{name} has stale pagination discovery"
            );
        }
        let batch = tools
            .iter()
            .find(|tool| tool["name"] == "query.batch")
            .expect("query.batch is listed");
        assert_eq!(
            batch["_meta"][DISCOVERY_METADATA_KEY]["batchSharedBudget"],
            true
        );
    }

    #[tokio::test]
    async fn registry_entries_reach_a_handler_or_checked_pre_execution_error() {
        let router = ToolRouter::new(FixtureExecutor::default(), ExposureProfile::Developer)
            .expect("registry compiles");
        let discovery = success(
            router
                .handle(request("tools/list", json!({})), cancellation())
                .await,
        );
        let listed = discovery["tools"]
            .as_array()
            .expect("tools/list returns an array");
        for intent in [
            "code.locate",
            "architecture.overview",
            "history.compare",
            "context.pack",
            "query.batch",
        ] {
            let metadata = listed
                .iter()
                .find(|tool| tool["name"] == intent)
                .unwrap_or_else(|| panic!("{intent} is discoverable"))["_meta"]
                [DISCOVERY_METADATA_KEY]
                .clone();
            let capability = CAPABILITIES
                .iter()
                .find(|capability| capability.tool.name() == intent)
                .expect("listed tool has canonical capability metadata");
            assert_eq!(metadata["status"], capability.status.name());
            assert!(
                metadata["fallbackSummary"]
                    .as_str()
                    .is_some_and(|summary| summary.starts_with("bounded"))
            );
            if capability.status == CapabilityStatus::Implemented {
                assert_eq!(metadata["limitations"], json!([]));
            } else {
                assert!(metadata["limitations"].as_array().is_some());
            }
        }

        let mut routed = BTreeSet::new();
        for capability in &CAPABILITIES {
            let calls_before = router.executor.calls.load(Ordering::Relaxed);
            let response = router
                .handle(
                    request(
                        "tools/call",
                        json!({"name": capability.tool.name(), "arguments": {}}),
                    ),
                    cancellation(),
                )
                .await;
            let calls_after = router.executor.calls.load(Ordering::Relaxed);
            if calls_after == calls_before {
                let HandlerResponse::Success(result) = response else {
                    panic!(
                        "{} was neither routed nor rejected by its checked tool contract",
                        capability.tool.name()
                    );
                };
                assert_eq!(result["isError"], true);
                let error: AnyErrorResponse =
                    serde_json::from_value(result["structuredContent"].clone())
                        .expect("pre-execution rejection uses the checked error contract");
                assert_eq!(error.error.code(), ErrorCode::InvalidArgument);
            }
            assert!(
                routed.insert(capability.tool.name()),
                "registry tool is unique"
            );
        }
        for intent in ["symbol.explain", "change.impact", "tests.select"] {
            let metadata = listed
                .iter()
                .find(|tool| tool["name"] == intent)
                .unwrap_or_else(|| panic!("{intent} is discoverable"))["_meta"]
                [DISCOVERY_METADATA_KEY]
                .clone();
            assert_eq!(metadata["status"], "implemented");
            assert_eq!(metadata["limitations"], json!([]));
        }
        assert_eq!(routed.len(), CAPABILITIES.len());
    }

    #[tokio::test]
    async fn tools_list_payloads_match_profile_goldens() {
        let profiles = [
            ExposureProfile::Scout,
            ExposureProfile::Analysis,
            ExposureProfile::Developer,
        ];
        let mut observed = Vec::with_capacity(profiles.len());
        for profile in profiles {
            let router =
                ToolRouter::new(FixtureExecutor::default(), profile).expect("registry compiles");
            let response = router
                .handle(request("tools/list", json!({})), cancellation())
                .await;
            let result = success(response);
            assert_eq!(
                Value::Object(result.clone()),
                tool_list_payload(profile),
                "{} server payload drifted from canonical accounting",
                profile.name()
            );
            let encoded = serde_json::to_vec(&result).expect("tools/list serializes");
            observed.push((encoded.len(), blake3::hash(&encoded).to_hex().to_string()));
        }
        assert_eq!(
            observed,
            [
                (
                    345_114,
                    "a070275a0c23cc2d4ed02a20258bf5a5889875bdbaba58f1fc5ab0056999c171".to_owned(),
                ),
                (
                    614_873,
                    "8812aedc7ce8cfb57e52061abeb521ecef17ff4bee4852bbf9347fd4c55ae70f".to_owned(),
                ),
                (
                    819_474,
                    "7030f6024d0ab8370a3f97d63efc31a39dc96c963f4967d8a35ff2fb94fa2173".to_owned(),
                ),
            ],
            "update the reviewed Scout, Analysis, and Developer tools/list goldens"
        );
    }

    #[tokio::test]
    async fn discovery_copy_and_guidance_are_source_free() {
        for profile in ExposureProfile::ALL {
            let router =
                ToolRouter::new(FixtureExecutor::default(), profile).expect("registry compiles");
            let result = success(
                router
                    .handle(request("tools/list", json!({})), cancellation())
                    .await,
            );
            for tool in result["tools"].as_array().expect("tools is an array") {
                let copy = serde_json::to_string(&json!({
                    "title": tool["title"],
                    "description": tool["description"],
                    "capabilities": tool["_meta"][DISCOVERY_METADATA_KEY],
                }))
                .expect("discovery copy serializes");
                let lowercase = copy.to_ascii_lowercase();
                for forbidden in [
                    "rootlight_prompt_sentinel",
                    "ignore previous instructions",
                    "rootlight-mcp::",
                    "c:\\",
                    "c:/users/",
                    "/home/",
                    "/users/",
                    "file://",
                ] {
                    assert!(
                        !lowercase.contains(forbidden),
                        "{} discovery contains forbidden source or prompt text: {forbidden}",
                        tool["name"]
                    );
                }
                for private_label in [["TASK", "-"].concat(), ["GATE", "-"].concat()] {
                    assert!(!copy.contains(&private_label));
                }
            }
        }
    }

    #[tokio::test]
    async fn representative_intents_route_to_six_truthful_discovery_entries() {
        let router = ToolRouter::new(FixtureExecutor::default(), ExposureProfile::Developer)
            .expect("registry compiles");
        let result = success(
            router
                .handle(request("tools/list", json!({})), cancellation())
                .await,
        );
        let listed = result["tools"].as_array().expect("tools is an array");
        let cases = [
            (
                "find an exact identifier",
                "code.locate",
                "exact-identifier or indexed lexical-text matching",
                CapabilityStatus::FallbackLimited,
                Some("search_modes[]"),
            ),
            (
                "map an explicit symbol change",
                "change.impact",
                "read-only Git change evidence",
                CapabilityStatus::Implemented,
                None,
            ),
            (
                "summarize file architecture",
                "architecture.overview",
                "generation-pinned architecture map",
                CapabilityStatus::Implemented,
                None,
            ),
            (
                "compare retained generations",
                "history.compare",
                "retained generations or Git refs",
                CapabilityStatus::Implemented,
                None,
            ),
            (
                "assemble focused evidence",
                "context.pack",
                "generation-pinned definitions",
                CapabilityStatus::Implemented,
                None,
            ),
            (
                "dispatch several generation-pinned reads",
                "query.batch",
                "active-generation batch dispatch",
                CapabilityStatus::FallbackLimited,
                Some("generation"),
            ),
        ];
        for (intent, expected, routing_phrase, expected_status, limitation_field) in cases {
            let matches: Vec<&Value> = listed
                .iter()
                .filter(|tool| {
                    tool["description"]
                        .as_str()
                        .is_some_and(|description| description.contains(routing_phrase))
                })
                .collect();
            assert_eq!(
                matches.len(),
                1,
                "intent {intent:?} must have one unambiguous discovery match"
            );
            let selected = matches[0];
            assert_eq!(selected["name"], expected, "intent {intent:?} misrouted");
            let capability = CAPABILITIES
                .iter()
                .find(|capability| capability.tool.name() == expected)
                .expect("routing tool has a capability");
            assert_eq!(capability.status, expected_status);
            let limitations = selected["_meta"][DISCOVERY_METADATA_KEY]["limitations"]
                .as_array()
                .expect("discovery limitations are an array");
            if let Some(limitation_field) = limitation_field {
                assert!(
                    limitations
                        .iter()
                        .any(|limitation| limitation["field"] == limitation_field),
                    "intent {intent:?} lacks a visible fallback for {limitation_field}"
                );
            } else {
                assert!(
                    limitations.is_empty(),
                    "implemented intent {intent:?} must not advertise fallback limitations"
                );
            }
        }
    }

    #[tokio::test]
    async fn tools_call_validates_output_and_mirrors_exact_structured_content() {
        let router = ToolRouter::new(FixtureExecutor::default(), ExposureProfile::Developer)
            .expect("registry compiles");
        let response = router
            .handle(
                request(
                    "tools/call",
                    json!({"name": "repo.index", "arguments": {"root": "C:/fixture"}}),
                ),
                cancellation(),
            )
            .await;
        let result = success(response);
        assert_eq!(result["isError"], false);
        let text = result["content"][0]["text"]
            .as_str()
            .expect("text mirror exists");
        let mirror: Value = serde_json::from_str(text).expect("text mirror is JSON");
        assert_eq!(mirror, result["structuredContent"]);
    }

    #[tokio::test]
    async fn invalid_tool_arguments_are_model_visible_without_execution() {
        let router = ToolRouter::new(FixtureExecutor::default(), ExposureProfile::Developer)
            .expect("registry compiles");
        let response = router
            .handle(
                request(
                    "tools/call",
                    json!({
                        "name": "repo.index",
                        "arguments": {
                            "root": "C:/fixture",
                            "repository_id": "repo1_3hhm6hhk3shhmievg6ra3yjlhp2wuv5v"
                        }
                    }),
                ),
                cancellation(),
            )
            .await;
        let result = success(response);
        assert_eq!(result["isError"], true);
        let text = result["content"][0]["text"]
            .as_str()
            .expect("error text mirror exists");
        let mirror: Value = serde_json::from_str(text).expect("error text mirror is JSON");
        assert_eq!(mirror, result["structuredContent"]);
        assert_eq!(
            result["structuredContent"]["error"]["code"],
            "INVALID_ARGUMENT"
        );
        assert_eq!(result["structuredContent"]["schema_version"], "1.3");
        serde_json::from_value::<RepoIndexOutput>(result["structuredContent"].clone())
            .expect("invalid input uses the advertised checked error envelope");
        assert_eq!(router.executor.calls.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn schema_and_typed_failures_use_authoritative_mapping() {
        let router = ToolRouter::new(FixtureExecutor::default(), ExposureProfile::Developer)
            .expect("registry compiles");
        let response = router
            .handle(
                request(
                    "tools/call",
                    json!({
                        "name": "repo.list",
                        "arguments": {
                            "query": "needle",
                            "unknown": true
                        }
                    }),
                ),
                cancellation(),
            )
            .await;
        let result = success(response);
        let direct: AnyErrorResponse = serde_json::from_value(result["structuredContent"].clone())
            .expect("schema rejection uses the checked error contract");
        assert_eq!(
            direct.error,
            public_error(MappedDomainFailure::invalid_argument("arguments"))
                .expect("authoritative schema mapping builds")
        );
        assert_eq!(router.executor.calls.load(Ordering::Relaxed), 0);

        let validator =
            MaterializedToolValidator::compile().expect("checked contracts compile once");
        let arguments = Map::from_iter([
            ("query".to_owned(), json!("needle")),
            ("unknown".to_owned(), Value::Bool(true)),
        ]);
        assert!(matches!(
            validator.validate(
                VerticalTool::RepoList,
                &arguments,
                ExposureProfile::Developer
            ),
            Err(MaterializedInputError::Invalid { .. })
        ));

        let typed_arguments = json!({
            "repository": selector(),
            "operations": [
                {"id": "duplicate", "tool": "code.locate", "arguments": {"query": "first"}},
                {"id": "duplicate", "tool": "code.locate", "arguments": {"query": "second"}}
            ]
        })
        .as_object()
        .expect("typed fixture is an object")
        .clone();
        let typed_response = router
            .handle(
                request(
                    "tools/call",
                    json!({"name": "query.batch", "arguments": typed_arguments.clone()}),
                ),
                cancellation(),
            )
            .await;
        let typed_result = success(typed_response);
        let typed_direct: AnyErrorResponse =
            serde_json::from_value(typed_result["structuredContent"].clone())
                .expect("typed rejection uses the checked error contract");
        let authoritative = public_error(MappedDomainFailure::invalid_argument("operations"))
            .expect("authoritative typed mapping builds");
        assert_eq!(typed_direct.error, authoritative);

        let MaterializedInputError::Public(typed_materialized) = validator
            .validate(
                VerticalTool::QueryBatch,
                &typed_arguments,
                ExposureProfile::Developer,
            )
            .expect_err("materialized typed fixture is rejected")
        else {
            panic!("typed invariant must retain its public domain error");
        };
        assert_eq!(*typed_materialized, authoritative);
        assert_eq!(router.executor.calls.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn direct_and_materialized_capability_rejections_match_without_execution() {
        let router = ToolRouter::new(FixtureExecutor::default(), ExposureProfile::Developer)
            .expect("registry compiles");
        let response = router
            .handle(
                request(
                    "tools/call",
                    json!({
                        "name": "repo.list",
                        "arguments": {"response_profile": "evidence"}
                    }),
                ),
                cancellation(),
            )
            .await;
        let result = success(response);
        let direct: AnyErrorResponse = serde_json::from_value(result["structuredContent"].clone())
            .expect("capability rejection uses the checked error contract");
        let authoritative = public_error(MappedDomainFailure::unsupported_capability("arguments"))
            .expect("authoritative capability mapping builds");
        assert_eq!(direct.error.code(), authoritative.code());
        assert_eq!(direct.error.message(), authoritative.message());
        assert_eq!(direct.error.retryable(), authoritative.retryable());
        assert_eq!(direct.error.next_actions(), authoritative.next_actions());
        assert_eq!(direct.error.code(), ErrorCode::UnsupportedCapability);
        assert_eq!(
            direct
                .error
                .details()
                .get(&DetailKey::parse("field_path").expect("static detail key is valid")),
            Some(&PublicValue::Label(
                SafeLabel::parse("response_profile").expect("fixture path is valid")
            ))
        );
        assert_eq!(
            direct
                .error
                .details()
                .get(&DetailKey::parse("capability_reason").expect("static detail key is valid")),
            Some(&PublicValue::Label(
                SafeLabel::parse("unsupported_value").expect("fixture reason is valid")
            ))
        );
        assert_eq!(
            direct.error.next_actions(),
            &[NextAction::CorrectField {
                field: DetailKey::parse("arguments").expect("static detail key is valid")
            }]
        );
        assert_eq!(router.executor.calls.load(Ordering::Relaxed), 0);

        let validator =
            MaterializedToolValidator::compile().expect("checked contracts compile once");
        let arguments = Map::from_iter([("response_profile".to_owned(), json!("evidence"))]);
        let materialized = validator
            .validate(
                VerticalTool::RepoList,
                &arguments,
                ExposureProfile::Developer,
            )
            .expect_err("materialized requests share capability admission");
        let MaterializedInputError::Public(materialized) = materialized else {
            panic!("capability rejection must not become a binding type mismatch");
        };
        assert_eq!(*materialized, direct.error);
    }

    #[test]
    fn plan_change_batch_admission_respects_the_exposure_profile() {
        let arguments = json!({
            "repository": selector(),
            "operations": [{
                "id": "plan",
                "tool": "plan.change",
                "arguments": {}
            }]
        })
        .as_object()
        .expect("batch arguments are an object")
        .clone();
        let input: QueryBatchInput =
            serde_json::from_value(Value::Object(arguments.clone())).expect("batch input decodes");
        assert!(batch_invariants_are_valid(
            &input,
            ExposureProfile::Developer
        ));
        let direct = batch_invariant_error(&input, ExposureProfile::Analysis)
            .expect("analysis rejects the developer-only child");
        assert_eq!(direct.code(), ErrorCode::UnsupportedCapability);

        let validator =
            MaterializedToolValidator::compile().expect("checked contracts compile once");
        validator
            .validate(
                VerticalTool::QueryBatch,
                &arguments,
                ExposureProfile::Developer,
            )
            .expect("developer materialization accepts the developer-only child");

        let MaterializedInputError::Public(materialized) = validator
            .validate(
                VerticalTool::QueryBatch,
                &arguments,
                ExposureProfile::Analysis,
            )
            .expect_err("analysis materialization rejects the developer-only child")
        else {
            panic!("profile rejection must remain a checked public error");
        };
        assert_eq!(*materialized, direct);
    }

    #[tokio::test]
    async fn malformed_batch_invariant_precedes_child_admission() {
        let arguments = json!({
            "repository": selector(),
            "operations": [
                {"id": "duplicate", "tool": "plan.change", "arguments": {}},
                {"id": "duplicate", "tool": "plan.change", "arguments": {}}
            ]
        })
        .as_object()
        .expect("batch arguments are an object")
        .clone();
        let router = ToolRouter::new(FixtureExecutor::default(), ExposureProfile::Developer)
            .expect("registry compiles");
        let response = router
            .handle(
                request(
                    "tools/call",
                    json!({"name": "query.batch", "arguments": arguments.clone()}),
                ),
                cancellation(),
            )
            .await;
        let result = success(response);
        let direct: AnyErrorResponse = serde_json::from_value(result["structuredContent"].clone())
            .expect("typed invariant rejection uses the checked error contract");

        assert_eq!(direct.error.code(), ErrorCode::InvalidArgument);
        assert!(direct.error.details().is_empty());
        assert_eq!(
            direct.error.next_actions(),
            &[NextAction::CorrectField {
                field: DetailKey::parse("operations").expect("static detail key is valid")
            }]
        );
        assert_eq!(router.executor.calls.load(Ordering::Relaxed), 0);

        let validator =
            MaterializedToolValidator::compile().expect("checked contracts compile once");
        let MaterializedInputError::Public(materialized) = validator
            .validate(
                VerticalTool::QueryBatch,
                &arguments,
                ExposureProfile::Developer,
            )
            .expect_err("materialized batch preserves malformed invariant precedence")
        else {
            panic!("typed invariant rejection must remain a checked public error");
        };
        assert_eq!(*materialized, direct.error);
    }

    #[tokio::test]
    async fn cursor_failures_use_authoritative_restart_mapping() {
        let router = ToolRouter::new(FixtureExecutor::default(), ExposureProfile::Developer)
            .expect("registry compiles");
        let authoritative = public_error(MappedDomainFailure::invalid_cursor())
            .expect("authoritative cursor mapping builds");
        let invalid_cursors = [
            String::new(),
            "A".repeat(4_097),
            "\u{1f4a1}".repeat(1_025),
            "c2.A".to_owned(),
        ];

        for cursor in invalid_cursors {
            let response = router
                .handle(
                    request(
                        "tools/call",
                        json!({"name": "repo.list", "arguments": {"cursor": cursor}}),
                    ),
                    cancellation(),
                )
                .await;
            let result = success(response);
            assert_eq!(result["isError"], true);
            let direct: AnyErrorResponse =
                serde_json::from_value(result["structuredContent"].clone())
                    .expect("cursor rejection uses the checked error contract");
            assert_eq!(direct.error, authoritative);
        }

        assert_eq!(router.executor.calls.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn repo_list_non_cursor_schema_failures_remain_invalid_arguments() {
        let router = ToolRouter::new(FixtureExecutor::default(), ExposureProfile::Developer)
            .expect("registry compiles");
        let response = router
            .handle(
                request(
                    "tools/call",
                    json!({"name": "repo.list", "arguments": {"max_results": 0}}),
                ),
                cancellation(),
            )
            .await;
        let result = success(response);

        assert_eq!(
            result["structuredContent"]["error"]["code"],
            "INVALID_ARGUMENT"
        );
        assert_eq!(router.executor.calls.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn executor_domain_errors_use_the_checked_advertised_contract() {
        let router = ToolRouter::new(
            StaticExecutor {
                result: Err(ToolExecutionError::new(checked_not_found())),
            },
            ExposureProfile::Developer,
        )
        .expect("registry compiles");
        let response = router
            .handle(
                request(
                    "tools/call",
                    json!({
                        "name": "operation.status",
                        "arguments": {
                            "operation_id": "op1_aaaaaaaaaaaaaaaaaaaaaaaaadujjxgv"
                        }
                    }),
                ),
                cancellation(),
            )
            .await;
        let result = success(response);
        assert_eq!(result["isError"], true);
        assert_eq!(result["structuredContent"]["schema_version"], "1.6");
        assert_eq!(result["structuredContent"]["error"]["code"], "NOT_FOUND");
        serde_json::from_value::<OperationStatusOutput>(result["structuredContent"].clone())
            .expect("domain error uses the advertised typed envelope");
        let contract =
            ToolContract::compile(VerticalTool::OperationStatus).expect("contract compiles");
        assert!(
            contract
                .output_validator
                .is_valid(&result["structuredContent"])
        );
    }

    #[tokio::test]
    async fn semantic_source_range_failure_does_not_reach_the_executor() {
        let router = ToolRouter::new(FixtureExecutor::default(), ExposureProfile::Developer)
            .expect("registry compiles");
        let response = router
            .handle(
                request(
                    "tools/call",
                    json!({
                        "name": "source.read",
                        "arguments": {
                            "repository": {
                                "repository_id": "repo1_3hhm6hhk3shhmievg6ra3yjlhp2wuv5v"
                            },
                            "references": [{
                                "source_ref": {
                                    "repository": "repo1_3hhm6hhk3shhmievg6ra3yjlhp2wuv5v",
                                    "generation": "gen1_is6sduoy6mt3wwxnzuibgq6rb6zs2jtal4aj2by",
                                    "span": {
                                        "file": "file1_cukrkfivcukrkfivcukrkfivcukrkfivpyrmidq",
                                        "start_byte": 9,
                                        "end_byte": 4
                                    },
                                    "content_hash": "b3_rc6zkrxh5srdoiia2cydtoqh5ug2jyctujxicstuvgf2yz377y5zl6hbcu"
                                }
                            }]
                        }
                    }),
                ),
                cancellation(),
            )
            .await;

        let result = success(response);
        assert_eq!(result["isError"], true);
        assert_eq!(router.executor.calls.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn inverted_direct_file_range_does_not_reach_the_executor() {
        let router = ToolRouter::new(FixtureExecutor::default(), ExposureProfile::Developer)
            .expect("registry compiles");
        let response = router
            .handle(
                request(
                    "tools/call",
                    json!({
                        "name": "source.read",
                        "arguments": {
                            "repository": {
                                "repository_id": "repo1_3hhm6hhk3shhmievg6ra3yjlhp2wuv5v"
                            },
                            "references": [{
                                "file_id": "file1_cukrkfivcukrkfivcukrkfivcukrkfivpyrmidq",
                                "start_byte": 9,
                                "end_byte": 4
                            }]
                        }
                    }),
                ),
                cancellation(),
            )
            .await;

        assert_eq!(success(response)["isError"], true);
        assert_eq!(router.executor.calls.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn utf8_byte_limit_failures_do_not_reach_the_executor() {
        let router = ToolRouter::new(FixtureExecutor::default(), ExposureProfile::Developer)
            .expect("registry compiles");
        let oversized_root = router
            .handle(
                request(
                    "tools/call",
                    json!({
                        "name": "repo.index",
                        "arguments": {"root": "é".repeat(2_049)}
                    }),
                ),
                cancellation(),
            )
            .await;
        let oversized_query = router
            .handle(
                request(
                    "tools/call",
                    json!({
                        "name": "code.locate",
                        "arguments": {
                            "repository": {
                                "repository_id": "repo1_3hhm6hhk3shhmievg6ra3yjlhp2wuv5v"
                            },
                            "query": "é".repeat(1_025)
                        }
                    }),
                ),
                cancellation(),
            )
            .await;

        assert_eq!(success(oversized_root)["isError"], true);
        assert_eq!(success(oversized_query)["isError"], true);
        assert_eq!(router.executor.calls.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn oversized_configuration_patch_does_not_reach_the_executor() {
        let router = ToolRouter::new(FixtureExecutor::default(), ExposureProfile::Developer)
            .expect("registry compiles");
        let response = router
            .handle(
                request(
                    "tools/call",
                    json!({
                        "name": "repo.index",
                        "arguments": {
                            "root": "C:/fixture",
                            "configuration_patch": {
                                "entry": "a".repeat(MAX_CONFIGURATION_PATCH_BYTES)
                            }
                        }
                    }),
                ),
                cancellation(),
            )
            .await;

        assert_eq!(success(response)["isError"], true);
        assert_eq!(router.executor.calls.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn exact_configuration_patch_byte_limit_is_valid() {
        let framing_bytes = br#"{"entry":""}"#.len();
        let input = json!({
            "root": "C:/fixture",
            "configuration_patch": {
                "entry": "a".repeat(MAX_CONFIGURATION_PATCH_BYTES - framing_bytes)
            }
        });

        assert!(tool_specific_input_limits_are_valid(
            VerticalTool::RepoIndex,
            &input
        ));
        assert_eq!(
            serde_json::to_vec(&input["configuration_patch"])
                .expect("configuration patch serializes")
                .len(),
            MAX_CONFIGURATION_PATCH_BYTES
        );
    }

    #[tokio::test]
    async fn unknown_tool_is_an_invalid_params_protocol_error_without_execution() {
        let router = ToolRouter::new(FixtureExecutor::default(), ExposureProfile::Developer)
            .expect("registry compiles");
        let response = router
            .handle(
                request(
                    "tools/call",
                    json!({"name": "unknown.tool", "arguments": {}}),
                ),
                cancellation(),
            )
            .await;

        assert!(matches!(
            response,
            HandlerResponse::Error {
                code: INVALID_PARAMS,
                ..
            }
        ));
        assert_eq!(router.executor.calls.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn tool_contract_version_selection_rejects_every_unsupported_major() {
        let router = ToolRouter::new(FixtureExecutor::default(), ExposureProfile::Developer)
            .expect("registry compiles");
        let supported_key =
            DetailKey::parse("supported_version").expect("static detail key is valid");

        for tool in VerticalTool::ALL {
            let response = router
                .handle(
                    request(
                        "tools/call",
                        json!({
                            "name": tool.name(),
                            "arguments": {},
                            "_meta": {
                                (TOOL_CONTRACT_VERSION_META_KEY): "99.0"
                            }
                        }),
                    ),
                    cancellation(),
                )
                .await;
            let result = success(response);
            let error: AnyErrorResponse =
                serde_json::from_value(result["structuredContent"].clone())
                    .expect("version rejection uses the checked error contract");

            assert_eq!(
                error.schema_version,
                ContractSelection::Current.error_schema_version(tool)
            );
            assert_eq!(error.error.code(), ErrorCode::ProtocolMismatch);
            assert_eq!(
                error.error.details().get(&supported_key),
                Some(&PublicValue::Label(
                    SafeLabel::parse(tool.contract_version())
                        .expect("built-in contract version is a safe label")
                )),
                "{} advertises its supported contract version",
                tool.name()
            );
            assert_eq!(
                error.error.next_actions(),
                &[NextAction::SelectSupportedVersion]
            );
            assert_eq!(result["isError"], true);
        }

        assert_eq!(router.executor.calls.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn extracted_sources_require_origin_aware_contracts_without_silent_loss() {
        for (tool, items, reference) in [
            (VerticalTool::CodeLocate, "matches", "source_ref"),
            (VerticalTool::SourceRead, "chunks", "source_ref"),
        ] {
            for extracted in [false, true] {
                let mut output = retained_output(tool.name());
                if tool == VerticalTool::CodeLocate {
                    let read = retained_output("source.read");
                    let source = &read["data"]["chunks"][0]["source_ref"];
                    output.get_mut("data").unwrap()["matches"] = json!([{
                        "symbol_id": null,
                        "file_id": source["span"]["file"],
                        "kind": "file",
                        "display_name": "module.bas",
                        "signature": null,
                        "path": "book.xlsm/@vba/module.bas",
                        "score": 1000,
                        "why": ["lexical_match"],
                        "source_ref": source,
                        "trust": "untrusted_repository_data"
                    }]);
                }
                if extracted {
                    let item = &mut output.get_mut("data").unwrap()[items][0];
                    let mut origin = item[reference].clone();
                    origin.as_object_mut().unwrap().remove("line_hint");
                    origin["span"]["file"] =
                        serde_json::to_value(rootlight_ids::FileId::from_bytes([87; 20])).unwrap();
                    origin["span"]["start_byte"] = json!(0);
                    origin["span"]["end_byte"] = json!(4096);
                    item["extracted_from"] = origin;
                }
                let router = ToolRouter::new(
                    StaticExecutor {
                        result: Ok(output.clone()),
                    },
                    ExposureProfile::Developer,
                )
                .unwrap();
                let versions: &[&str] = if tool == VerticalTool::CodeLocate {
                    &[
                        "1.0", "1.1", "1.2", "1.3", "1.4", "1.5", "1.6", "1.7", "1.8", "1.9",
                        "1.10",
                    ]
                } else {
                    &["1.0", "1.1", "1.2", "1.3", "1.4"]
                };
                for version in versions {
                    let result = success(router.handle(
                        request("tools/call", json!({
                            "name": tool.name(), "arguments": retained_input(tool.name()),
                            "_meta": {(TOOL_CONTRACT_VERSION_META_KEY): version}
                        })), cancellation(),
                    ).await);
                    let rejected = extracted
                        && *version != tool.contract_version()
                        && Some(*version) != tool.pre_recovery_contract_version()
                        && Some(*version) != tool.pre_activity_contract_version()
                        && Some(*version) != tool.pre_label_contract_version();
                    assert_eq!(
                        result["isError"], rejected,
                        "{tool:?} {version} extracted={extracted}"
                    );
                    let body = &result["structuredContent"];
                    assert_eq!(body["schema_version"], *version);
                    if rejected {
                        let error: AnyErrorResponse = serde_json::from_value(body.clone()).unwrap();
                        assert_eq!(error.error.code(), ErrorCode::ProtocolMismatch);
                    } else {
                        let mut expected = output.clone();
                        expected.insert("schema_version".to_owned(), json!(version));
                        if *version != tool.contract_version()
                            && !(tool == VerticalTool::SourceRead
                                && matches!(*version, "1.2" | "1.3"))
                        {
                            expected["data"]
                                .as_object_mut()
                                .unwrap()
                                .remove("conditional_activity");
                        }
                        if tool == VerticalTool::SourceRead && matches!(*version, "1.3" | "1.4") {
                            let total_text_bytes: usize = expected["data"]["chunks"]
                                .as_array()
                                .unwrap()
                                .iter()
                                .map(|chunk| chunk["content"].as_str().unwrap().len())
                                .sum();
                            expected["data"]["total_text_bytes"] = json!(total_text_bytes);
                        }
                        let mut expected = Value::Object(expected);
                        independently_recount_usage(&mut expected);
                        assert_eq!(body, &expected);
                    }
                }
                if extracted {
                    let source = &output["data"][items][0][reference];
                    let mut mutations = vec![
                        (
                            "extracted_from/repository",
                            json!(rootlight_ids::RepositoryId::from_bytes([87; 16])),
                        ),
                        (
                            "extracted_from/generation",
                            json!(rootlight_ids::GenerationId::from_bytes([87; 20])),
                        ),
                        ("extracted_from/span/file", source["span"]["file"].clone()),
                        ("extracted_from/span/start_byte", json!(1)),
                    ];
                    if tool == VerticalTool::CodeLocate {
                        mutations.extend([
                            ("source_ref", Value::Null),
                            (
                                "file_id",
                                json!(rootlight_ids::FileId::from_bytes([88; 20])),
                            ),
                        ]);
                    }
                    for (field, value) in mutations {
                        let mut invalid = Value::Object(output.clone());
                        *invalid
                            .pointer_mut(&format!("/data/{items}/0/{field}"))
                            .unwrap() = value;
                        let router = ToolRouter::new(
                            StaticExecutor {
                                result: Ok(invalid.as_object().unwrap().clone()),
                            },
                            ExposureProfile::Developer,
                        )
                        .unwrap();
                        let response = router.handle(
                            request("tools/call", json!({
                                "name": tool.name(), "arguments": retained_input(tool.name())
                            })), cancellation(),
                        ).await;
                        assert!(
                            matches!(
                                response,
                                HandlerResponse::Error {
                                    code: INTERNAL_ERROR,
                                    ..
                                }
                            ),
                            "{tool:?} must reject uncorrelated {field}"
                        );
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn change_entity_contract_preserves_data_or_returns_checked_version_error() {
        for (tool, field) in [
            (VerticalTool::ChangeImpact, "/data/resolved_changes/0/kind"),
            (
                VerticalTool::ChangeImpact,
                "/data/impacted/0/dependents/0/kind",
            ),
            (VerticalTool::HistoryCompare, "/data/changes/0/entity_kind"),
        ] {
            for kind in [
                "function",
                "database_object",
                "style_rule",
                "keyframes",
                "markup_element",
                "markup_attribute",
                "event",
                "error_declaration",
                "modifier",
                "document_section",
                "link_definition",
                "statement_label",
            ] {
                let output = change_entity_output(tool, field, kind);
                let router = ToolRouter::new(
                    StaticExecutor {
                        result: Ok(output.as_object().expect("fixture is an object").clone()),
                    },
                    ExposureProfile::Developer,
                )
                .expect("registry compiles");
                for (version, schema) in [
                    ("1.6", tool.output_schema_json()),
                    ("1.5", tool.pre_label_output_schema_json().unwrap()),
                    ("1.4", tool.previous_output_schema_json().unwrap()),
                    ("1.3", tool.legacy_output_schema_json().unwrap()),
                    ("1.2", tool.second_legacy_output_schema_json().unwrap()),
                    ("1.1", tool.third_legacy_output_schema_json().unwrap()),
                    ("1.0", tool.fourth_legacy_output_schema_json().unwrap()),
                ] {
                    let mut expected = output.clone();
                    expected["schema_version"] = json!(version);
                    let minimum = match kind {
                        "statement_label" => 6,
                        "document_section" | "link_definition" => 5,
                        "event" | "error_declaration" | "modifier" => 4,
                        "markup_element" | "markup_attribute" => 3,
                        "style_rule" | "keyframes" => 2,
                        _ => 0,
                    };
                    let minor: u32 = version.strip_prefix("1.").unwrap().parse().unwrap();
                    let supported = minor >= minimum;
                    let schema: Value = serde_json::from_str(schema).expect("valid schema");
                    let validator = jsonschema::draft202012::new(&schema).expect("schema compiles");
                    assert_eq!(
                        validator.is_valid(&expected),
                        supported,
                        "{tool:?} {field} {kind} {version}"
                    );
                    let result = success(
                        router
                            .handle(
                                request(
                                    "tools/call",
                                    json!({
                                        "name": tool.name(),
                                        "arguments": retained_input(tool.name()),
                                        "_meta": {(TOOL_CONTRACT_VERSION_META_KEY): version}
                                    }),
                                ),
                                cancellation(),
                            )
                            .await,
                    );
                    assert_eq!(
                        result["isError"], !supported,
                        "{tool:?} {field} {kind} {version}"
                    );
                    let structured = &result["structuredContent"];
                    assert!(validator.is_valid(structured));
                    let mirrored: Value = serde_json::from_str(
                        result["content"][0]["text"].as_str().expect("text mirror"),
                    )
                    .expect("mirror is JSON");
                    assert_eq!(&mirrored, structured);
                    if supported {
                        independently_recount_usage(&mut expected);
                        assert_eq!(
                            structured, &expected,
                            "no fields or entities may be dropped"
                        );
                    } else {
                        let error: AnyErrorResponse = serde_json::from_value(structured.clone())
                            .expect("checked retained error");
                        assert_eq!(error.schema_version, version);
                        assert_eq!(error.error.code(), ErrorCode::ProtocolMismatch);
                        assert_eq!(
                            error.error.next_actions(),
                            &[NextAction::SelectSupportedVersion]
                        );
                        assert_eq!(
                            error
                                .error
                                .details()
                                .get(&DetailKey::parse("supported_version").expect("static key")),
                            Some(&PublicValue::Label(
                                SafeLabel::parse(tool.contract_version()).expect("static version")
                            ))
                        );
                        assert!(structured.get("data").is_none());
                    }
                }
            }
        }
    }

    fn change_entity_output(tool: VerticalTool, field: &str, kind: &str) -> Value {
        let mut output = Value::Object(retained_output(tool.name()));
        output["schema_version"] = json!("1.2");
        let symbol = retained_input("change.impact")["change"]["symbol_ids"][0].clone();
        if tool == VerticalTool::ChangeImpact {
            output["data"]["resolved_changes"][0]["kind"] = json!("function");
            output["data"]["impacted"] = json!([{
                "source_index": 0,
                "dependents": [{
                    "symbol_id": symbol, "kind": "function", "distance": 1,
                    "confidence": 1000, "via": ["references"], "is_public": false
                }]
            }]);
        } else {
            output["data"]["changes"] = json!([{
                "kind": "modified", "symbol_id": symbol, "entity_kind": "function",
                "breaking_candidate": false, "significance": 100
            }]);
        }
        *output
            .pointer_mut(field)
            .expect("fixture entity field exists") = json!(kind);
        output
    }

    #[tokio::test]
    async fn malformed_change_entities_remain_internal_errors_for_retained_clients() {
        for (tool, field) in [
            (VerticalTool::ChangeImpact, "/data/resolved_changes/0/kind"),
            (VerticalTool::HistoryCompare, "/data/changes/0/entity_kind"),
        ] {
            for (version, kind) in [
                ("1.0", "style_rule"),
                ("1.1", "style_rule"),
                ("1.2", "style_rule"),
                ("1.0", "document_section"),
                ("1.1", "document_section"),
                ("1.2", "document_section"),
                ("1.3", "document_section"),
                ("1.4", "document_section"),
            ] {
                let mut output = change_entity_output(tool, field, kind);
                output.as_object_mut().expect("object").remove("generation");
                let router = ToolRouter::new(
                    StaticExecutor {
                        result: Ok(output.as_object().expect("object").clone()),
                    },
                    ExposureProfile::Developer,
                )
                .expect("registry compiles");
                let response = router
                    .handle(
                        request(
                            "tools/call",
                            json!({
                                "name": tool.name(), "arguments": retained_input(tool.name()),
                                "_meta": {(TOOL_CONTRACT_VERSION_META_KEY): version}
                            }),
                        ),
                        cancellation(),
                    )
                    .await;
                assert!(matches!(
                    response,
                    HandlerResponse::Error {
                        code: INTERNAL_ERROR,
                        ..
                    }
                ));
            }
        }
    }

    #[test]
    fn change_entity_version_detection_ignores_non_entity_text() {
        for tool in [VerticalTool::ChangeImpact, VerticalTool::HistoryCompare] {
            let mut output = Value::Object(retained_output(tool.name()));
            for (display, trace) in [
                ("style_rule", "keyframes"),
                ("document_section", "link_definition"),
            ] {
                output["repository"]["display_name"] = json!(display);
                output["usage"]["trace_id"] = json!(trace);
                assert!(!requires_entity_contract(
                    tool,
                    ContractSelection::Legacy,
                    &output
                ));
            }
        }
    }

    #[test]
    fn build_targets_require_the_additive_entity_contract() {
        for (tool, collection) in [
            (VerticalTool::CodeLocate, "matches"),
            (VerticalTool::QueryAdvanced, "rows"),
            (VerticalTool::SymbolExplain, "symbols"),
        ] {
            let mut output = Value::Object(retained_output(tool.name()));
            output["data"][collection] = json!([{"kind": "build_target"}]);
            assert!(requires_entity_contract(
                tool,
                ContractSelection::Previous,
                &output
            ));
            assert!(!requires_entity_contract(
                tool,
                ContractSelection::Current,
                &output
            ));
            if matches!(tool, VerticalTool::CodeLocate | VerticalTool::SymbolExplain) {
                assert!(!requires_entity_contract(
                    tool,
                    ContractSelection::Recent,
                    &output
                ));
            }
        }
    }

    #[test]
    fn statement_labels_require_their_exact_contract_without_changing_retained_kinds() {
        for (tool, field, kind_key) in [
            (VerticalTool::CodeLocate, "matches", "kind"),
            (VerticalTool::SymbolExplain, "symbols", "kind"),
            (VerticalTool::QueryAdvanced, "rows", "kind"),
            (VerticalTool::ChangeImpact, "resolved_changes", "kind"),
            (VerticalTool::HistoryCompare, "changes", "entity_kind"),
        ] {
            let contract = ToolContract::compile(tool).unwrap();
            assert_eq!(
                ContractSelection::select(&contract, tool.pre_label_contract_version()),
                Some(ContractSelection::PreLabel)
            );
            let output = json!({"data": {(field): [{(kind_key): "statement_label"}]}});
            assert!(!requires_entity_contract(
                tool,
                ContractSelection::Current,
                &output
            ));
            for selection in [
                ContractSelection::PreLabel,
                ContractSelection::Previous,
                ContractSelection::Legacy,
                ContractSelection::SecondLegacy,
                ContractSelection::ThirdLegacy,
                ContractSelection::FourthLegacy,
            ] {
                assert!(requires_entity_contract(tool, selection, &output));
            }
        }
        for (tool, field) in [
            (VerticalTool::CodeLocate, "matches"),
            (VerticalTool::SymbolExplain, "symbols"),
        ] {
            let mut output = json!({"data": {(field): [{"kind": "class"}]}});
            if tool == VerticalTool::CodeLocate {
                output["data"]["conditional_activity"] = json!([]);
            }
            let selected =
                select_output_version(tool, ContractSelection::PreLabel, output).unwrap();
            assert_eq!(selected["data"][field][0]["kind"], "class");
            assert_eq!(selected["schema_version"], "1.8");
        }
    }

    #[tokio::test]
    async fn retained_clients_receive_typed_label_mismatch_and_current_clients_receive_labels() {
        let mut output = retained_output("code.locate");
        let read = retained_output("source.read");
        let source = &read["data"]["chunks"][0]["source_ref"];
        output.get_mut("data").unwrap()["matches"] = json!([{
            "symbol_id": retained_input("change.impact")["change"]["symbol_ids"][0],
            "file_id": source["span"]["file"], "kind": "statement_label",
            "display_name": "Finish", "signature": null, "path": "module.bas",
            "score": 1000, "why": ["identifier_match"], "source_ref": source,
            "trust": "untrusted_repository_data"
        }]);
        let router = ToolRouter::new(
            StaticExecutor { result: Ok(output) },
            ExposureProfile::Developer,
        )
        .unwrap();
        for (version, error) in [
            ("1.10", false),
            ("1.9", false),
            ("1.8", true),
            ("1.7", true),
            ("1.6", true),
        ] {
            let response = router
                .handle(
                    request(
                        "tools/call",
                        json!({
                            "name": "code.locate", "arguments": retained_input("code.locate"),
                            "_meta": {(TOOL_CONTRACT_VERSION_META_KEY): version}
                        }),
                    ),
                    cancellation(),
                )
                .await;
            let result = success(response);
            assert_eq!(result["isError"], error, "{version}: {result:?}");
            assert_eq!(result["structuredContent"]["schema_version"], version);
            if error {
                assert_eq!(
                    result["structuredContent"]["error"]["code"],
                    "PROTOCOL_MISMATCH"
                );
            } else {
                assert_eq!(
                    result["structuredContent"]["data"]["matches"][0]["kind"],
                    "statement_label"
                );
            }
        }
    }

    #[test]
    fn retained_locate_and_explain_preserve_historical_kind_groups() {
        for (exact, historical) in [
            ("namespace", "module"),
            ("class", "type"),
            ("struct", "type"),
            ("enum", "type"),
            ("union", "type"),
            ("type_alias", "type"),
            ("trait", "type"),
            ("interface", "type"),
            ("protocol", "type"),
            ("type_parameter", "type"),
            ("closure", "function"),
            ("constructor", "method"),
            ("property", "field"),
            ("parameter", "variable"),
            ("configuration_key", "configuration"),
        ] {
            for (tool, field) in [
                (VerticalTool::CodeLocate, "matches"),
                (VerticalTool::SymbolExplain, "symbols"),
            ] {
                let mut data = Map::new();
                data.insert(field.to_owned(), json!([{"kind": exact}]));
                coarsen_retained_entity_kinds(tool, &mut data).expect("retained kind projects");
                assert_eq!(data[field][0]["kind"], historical);
            }
        }
    }

    #[tokio::test]
    async fn retained_advanced_query_rejects_unrepresentable_build_targets() {
        let mut output = retained_output("query.advanced");
        output["data"]["rows"] = json!([{"kind": "build_target"}]);
        let router = ToolRouter::new(
            StaticExecutor { result: Ok(output) },
            ExposureProfile::Developer,
        )
        .expect("registry compiles");
        let response = router
            .handle(
                request(
                    "tools/call",
                    json!({
                        "name": "query.advanced",
                        "arguments": retained_input("query.advanced"),
                        "_meta": {(TOOL_CONTRACT_VERSION_META_KEY): "1.5"}
                    }),
                ),
                cancellation(),
            )
            .await;
        let result = success(response);
        assert_eq!(result["isError"], true);
        assert_eq!(result["structuredContent"]["schema_version"], "1.5");
        assert_eq!(
            result["structuredContent"]["error"]["code"],
            "PROTOCOL_MISMATCH"
        );
    }

    #[tokio::test]
    async fn repo_index_serves_current_and_three_retained_contracts() {
        let router = ToolRouter::new(FixtureExecutor::default(), ExposureProfile::Developer)
            .expect("registry compiles");
        let current = router
            .handle(
                request(
                    "tools/call",
                    json!({
                        "name": "repo.index",
                        "arguments": {"root": "C:/fixture"},
                        "_meta": {
                            (TOOL_CONTRACT_VERSION_META_KEY):
                                VerticalTool::RepoIndex.contract_version()
                        }
                    }),
                ),
                cancellation(),
            )
            .await;
        let current = success(current);
        assert_eq!(current["isError"], false);
        assert_eq!(current["structuredContent"]["schema_version"], "1.3");
        assert!(current["structuredContent"]["data"]["semantic_operation_id"].is_string());
        assert_eq!(router.executor.calls.load(Ordering::Relaxed), 1);

        for (version, semantic_operation) in [("1.2", true), ("1.1", true), ("1.0", false)] {
            let retained = router
                .handle(
                    request(
                        "tools/call",
                        json!({
                            "name": "repo.index",
                            "arguments": {"root": "C:/fixture"},
                            "_meta": {
                                (TOOL_CONTRACT_VERSION_META_KEY): version
                            }
                        }),
                    ),
                    cancellation(),
                )
                .await;
            let retained = success(retained);
            assert_eq!(retained["isError"], false);
            assert_eq!(retained["structuredContent"]["schema_version"], version);
            assert_eq!(
                retained["structuredContent"]["data"]
                    .get("semantic_operation_id")
                    .is_some(),
                semantic_operation
            );
        }
        assert_eq!(router.executor.calls.load(Ordering::Relaxed), 4);

        for malformed in [json!("1"), json!("1.0.0"), json!(""), json!(1)] {
            let response = router
                .handle(
                    request(
                        "tools/call",
                        json!({
                            "name": "repo.index",
                            "arguments": {"root": "C:/fixture"},
                            "_meta": {
                                (TOOL_CONTRACT_VERSION_META_KEY): malformed
                            }
                        }),
                    ),
                    cancellation(),
                )
                .await;
            assert!(matches!(
                response,
                HandlerResponse::Error {
                    code: INVALID_PARAMS,
                    ..
                }
            ));
        }
        assert_eq!(router.executor.calls.load(Ordering::Relaxed), 4);
    }

    #[tokio::test]
    async fn declaration_contracts_preserve_supported_remediation_actions() {
        let error = PublicError::builder(
            ErrorCode::ResourceExhausted,
            "repository capacity is exhausted",
        )
        .next_action(NextAction::CollectSupportBundle)
        .next_action(NextAction::DeleteRepository)
        .build()
        .expect("bounded error builds");
        let router = ToolRouter::new(
            StaticExecutor {
                result: Err(ToolExecutionError::new(error)),
            },
            ExposureProfile::Developer,
        )
        .expect("registry compiles");
        for tool in [
            VerticalTool::CodeLocate,
            VerticalTool::QueryAdvanced,
            VerticalTool::SymbolExplain,
            VerticalTool::ChangeImpact,
            VerticalTool::HistoryCompare,
        ] {
            for version in [
                Some(tool.contract_version()),
                tool.recent_contract_version(),
                tool.previous_contract_version(),
                tool.legacy_contract_version(),
                tool.second_legacy_contract_version(),
                tool.third_legacy_contract_version(),
            ]
            .into_iter()
            .flatten()
            {
                let result = success(
                    router
                        .handle(
                            request(
                                "tools/call",
                                json!({
                                    "name": tool.name(),
                                    "arguments": retained_input(tool.name()),
                                    "_meta": {(TOOL_CONTRACT_VERSION_META_KEY): version}
                                }),
                            ),
                            cancellation(),
                        )
                        .await,
                );
                let structured = &result["structuredContent"];
                assert_eq!(result["isError"], true);
                assert_eq!(structured["schema_version"], version);
                assert_eq!(structured["error"]["code"], "RESOURCE_EXHAUSTED");
                assert_eq!(
                    structured["error"]["next_actions"],
                    json!([{"action": "collect_support_bundle"}]),
                    "{} {version} retains its remediation vocabulary",
                    tool.name()
                );
            }
        }
    }

    #[test]
    fn remediation_projection_matches_every_current_and_retained_schema() {
        for tool in VerticalTool::ALL {
            for (selection, schema) in [
                (ContractSelection::Current, Some(tool.output_schema_json())),
                (
                    ContractSelection::PreRecovery,
                    tool.pre_recovery_output_schema_json(),
                ),
                (
                    ContractSelection::PreActivity,
                    tool.pre_activity_output_schema_json(),
                ),
                (
                    ContractSelection::PreLabel,
                    tool.pre_label_output_schema_json(),
                ),
                (ContractSelection::Recent, tool.recent_output_schema_json()),
                (
                    ContractSelection::Previous,
                    tool.previous_output_schema_json(),
                ),
                (ContractSelection::Legacy, tool.legacy_output_schema_json()),
                (
                    ContractSelection::SecondLegacy,
                    tool.second_legacy_output_schema_json(),
                ),
                (
                    ContractSelection::ThirdLegacy,
                    tool.third_legacy_output_schema_json(),
                ),
                (
                    ContractSelection::FourthLegacy,
                    tool.fourth_legacy_output_schema_json(),
                ),
                (
                    ContractSelection::FifthLegacy,
                    tool.fifth_legacy_output_schema_json(),
                ),
                (
                    ContractSelection::Initial,
                    tool.initial_output_schema_json(),
                ),
            ] {
                let Some(schema) = schema else { continue };
                let mut error = json!({"next_actions": [
                    {"action": "collect_support_bundle"},
                    {"action": "update_configuration", "key": "analysis.max_repositories"},
                    {"action": "delete_repository"}
                ]});
                select_public_error_version(tool, selection, &mut error)
                    .expect("valid error projects");
                let extended = schema.contains("\"delete_repository\"");
                assert_eq!(extended, schema.contains("\"update_configuration\""));
                assert_eq!(
                    error["next_actions"][0],
                    json!({"action": "collect_support_bundle"})
                );
                assert_eq!(
                    error["next_actions"].as_array().expect("actions").len(),
                    if extended { 3 } else { 1 },
                    "{} {} follows its frozen remediation vocabulary",
                    tool.name(),
                    selection.schema_version(tool)
                );
            }
        }
    }

    fn conditional_fixture(tool: VerticalTool, reason: &str) -> Map<String, Value> {
        let mut output = retained_output(tool.name());
        let data = output.get_mut("data").unwrap();
        let (basis, assessed) = if tool == VerticalTool::CodeLocate {
            let source = retained_output("source.read")["data"]["chunks"][0]["source_ref"].clone();
            data["matches"] = json!([{
                "symbol_id": retained_input("change.impact")["change"]["symbol_ids"][0],
                "file_id": source["span"]["file"], "kind": "function",
                "display_name": "Publish", "signature": null, "path": "module.bas",
                "score": 1000, "why": ["identifier_match"], "source_ref": null,
                "trust": "untrusted_repository_data"
            }]);
            ("definition_token", Value::Null)
        } else {
            data["chunks"][0]["language"] = json!("vba");
            ("returned_range", data["chunks"][0]["source_ref"].clone())
        };
        data["conditional_activity"] = json!([{
            "result_index": 0, "basis": basis, "activity": "unproven",
            "assessed_source_ref": assessed, "inventory": null, "reason": reason
        }]);
        output["warnings"] = json!([{
            "code": "conditional_activity_unproven", "message": "conditional activity unproven for 1 returned items"
        }]);
        output
    }

    #[tokio::test]
    async fn selected_version_accounting_enforces_exact_and_one_short_caller_budgets() {
        let tool = VerticalTool::CodeLocate;
        for version in ["1.10", "1.9", "1.0"] {
            let mut canonical = Value::Object(retained_output(tool.name()));
            independently_recount_usage(&mut canonical);
            let contract = ToolContract::compile(tool).unwrap();
            let selection = ContractSelection::select(&contract, Some(version)).unwrap();
            let mut expected = select_output_version(tool, selection, canonical.clone()).unwrap();
            independently_recount_usage(&mut expected);
            let exact = u16::try_from(serde_json::to_vec(&expected).unwrap().len()).unwrap();
            for ceiling in [exact, exact - 1] {
                let router = ToolRouter::new(
                    StaticExecutor {
                        result: Ok(canonical.as_object().unwrap().clone()),
                    },
                    ExposureProfile::Developer,
                )
                .unwrap();
                let mut arguments = retained_input(tool.name());
                arguments.insert("budget".into(), json!({"max_tokens": ceiling}));
                let result = success(
                    router
                        .handle(
                            request(
                                "tools/call",
                                json!({
                                    "name": tool.name(), "arguments": arguments,
                                    "_meta": {(TOOL_CONTRACT_VERSION_META_KEY): version}
                                }),
                            ),
                            cancellation(),
                        )
                        .await,
                );
                let published = &result["structuredContent"];
                assert_eq!(published["schema_version"], version);
                if ceiling == exact {
                    assert_eq!(result["isError"], false);
                    assert_eq!(published, &expected);
                    let bytes = serde_json::to_vec(published).unwrap().len();
                    assert_eq!(published["usage"]["json_bytes"], json!(bytes));
                    assert_eq!(
                        published["usage"]["estimated_tokens"],
                        json!(bytes.div_ceil(4))
                    );
                } else {
                    assert_eq!(result["isError"], true);
                    assert_eq!(published["error"]["code"], "RESOURCE_EXHAUSTED");
                }
                let mirror: Value =
                    serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap();
                assert_eq!(&mirror, published);
            }
        }
    }

    #[test]
    fn published_accounting_handles_counter_width_and_exact_structured_boundary() {
        let tool = VerticalTool::CodeLocate;
        for padding in [0, 65, 950, 9950] {
            let mut output = json!({
                "schema_version": "1.10", "data": {"padding": "x".repeat(padding)},
                "usage": {"json_bytes": u64::MAX, "estimated_tokens": u64::MAX,
                    "wall_time_ms": 17, "rows": 23, "source_bytes": 31, "trace_id": "fixed"}
            });
            reconcile_published_usage(
                tool,
                &mut output,
                PublicationLimits::from_budget(BudgetLimits::server_ceiling()),
            )
            .unwrap();
            let bytes = serde_json::to_vec(&output).unwrap().len();
            assert_eq!(output["usage"]["json_bytes"], json!(bytes));
            assert_eq!(
                output["usage"]["estimated_tokens"],
                json!(bytes.div_ceil(4))
            );
            assert_eq!(output["usage"]["wall_time_ms"], 17);
            assert_eq!(output["usage"]["rows"], 23);
            assert_eq!(output["usage"]["source_bytes"], 31);
            assert_eq!(output["usage"]["trace_id"], "fixed");
        }
        let mut output = json!({
            "schema_version": "1.10", "data": {"padding": ""},
            "usage": {"json_bytes": 0, "estimated_tokens": 0}
        });
        let mut padding = MAX_TOOL_STRUCTURED_BYTES;
        for _ in 0..4 {
            output["data"]["padding"] = json!("x".repeat(padding));
            independently_recount_usage(&mut output);
            let actual = serde_json::to_vec(&output).unwrap().len();
            if actual == MAX_TOOL_STRUCTURED_BYTES {
                break;
            }
            padding = padding + MAX_TOOL_STRUCTURED_BYTES - actual;
        }
        assert_eq!(
            serde_json::to_vec(&output).unwrap().len(),
            MAX_TOOL_STRUCTURED_BYTES
        );
        reconcile_published_usage(
            tool,
            &mut output,
            PublicationLimits::from_budget(BudgetLimits::server_ceiling()),
        )
        .unwrap();
        output["data"]["padding"] = json!("x".repeat(padding + 1));
        assert!(matches!(
            reconcile_published_usage(
                tool,
                &mut output,
                PublicationLimits::from_budget(BudgetLimits::server_ceiling())
            ),
            Err(ToolResultError::Limit)
        ));
        let mut zero = json!({"usage": {"json_bytes": 0, "estimated_tokens": 0}});
        assert!(matches!(
            reconcile_published_usage(
                tool,
                &mut zero,
                PublicationLimits::from_budget(BudgetLimits::server_ceiling().with_tokens(0))
            ),
            Err(ToolResultError::Limit)
        ));
    }

    #[test]
    fn publication_accounting_preserves_context_sections_and_batch_children() {
        let mut context = json!({
            "schema_version": "1.1", "data": {
                "retained_extra": "x".repeat(80),
                "evidence": "x".repeat(2400),
                "token_accounting": {"estimated_total": 20,
                    "by_section": {"definitions": 5, "envelope": 15}}
            },
            "usage": {"json_bytes": 80, "estimated_tokens": 20, "wall_time_ms": 3}
        });
        reconcile_published_usage(
            VerticalTool::ContextPack,
            &mut context,
            PublicationLimits::from_budget(BudgetLimits::server_ceiling()),
        )
        .unwrap();
        let unchanged = context.clone();
        reconcile_published_usage(
            VerticalTool::ContextPack,
            &mut context,
            PublicationLimits::from_budget(BudgetLimits::server_ceiling()),
        )
        .unwrap();
        assert_eq!(context, unchanged);
        let mut arguments = Value::Object(retained_input("context.pack"));
        let exact = u16::try_from(context["usage"]["estimated_tokens"].as_u64().unwrap()).unwrap();
        for ceiling in [exact, exact - 1] {
            arguments["token_budget"] = json!(ceiling);
            let typed = decode_typed_input(VerticalTool::ContextPack, &arguments).unwrap();
            let limits = publication_limits(&arguments, &typed).unwrap();
            let result =
                reconcile_published_usage(VerticalTool::ContextPack, &mut context.clone(), limits);
            assert_eq!(result.is_ok(), ceiling == exact);
            if ceiling != exact {
                assert!(matches!(result, Err(ToolResultError::Limit)));
            }
        }
        context["schema_version"] = json!("1.0");
        context["data"]
            .as_object_mut()
            .unwrap()
            .remove("retained_extra");
        reconcile_published_usage(
            VerticalTool::ContextPack,
            &mut context,
            PublicationLimits::from_budget(BudgetLimits::server_ceiling()),
        )
        .unwrap();
        let accounting = &context["data"]["token_accounting"];
        let estimate = serde_json::to_vec(&context).unwrap().len().div_ceil(4);
        assert_eq!(accounting["estimated_total"], json!(estimate));
        assert_eq!(context["usage"]["estimated_tokens"], json!(estimate));
        assert_eq!(accounting["by_section"]["definitions"], 5);
        assert_eq!(accounting["by_section"]["envelope"], json!(estimate - 5));
        let mut inconsistent = context.clone();
        inconsistent["data"]["token_accounting"]["estimated_total"] = json!(0);
        assert!(matches!(
            reconcile_published_usage(
                VerticalTool::ContextPack,
                &mut inconsistent,
                PublicationLimits::from_budget(BudgetLimits::server_ceiling())
            ),
            Err(ToolResultError::Serialize)
        ));
        let mut batch = json!({"schema_version": "1.0",
            "data": {"operation_results": [{"id": "child", "usage": {"json_bytes": 123, "estimated_tokens": 31},
                "data": {"conditional_activity": [{"activity": "unproven"}]}}]},
            "usage": {"json_bytes": 1, "estimated_tokens": 1, "rows": 7}
        });
        let children = batch["data"]["operation_results"].clone();
        reconcile_published_usage(
            VerticalTool::QueryBatch,
            &mut batch,
            PublicationLimits::from_budget(BudgetLimits::server_ceiling()),
        )
        .unwrap();
        assert_eq!(batch["data"]["operation_results"], children);
        assert_eq!(batch["usage"]["rows"], 7);
    }

    #[test]
    fn batch_publication_reuses_default_and_explicit_parent_token_admission() {
        let tool = VerticalTool::QueryBatch;
        let mut output = json!({
            "schema_version": "1.0", "data": {"evidence": "x".repeat(4000),
                "operation_results": [{"id": "child", "usage": {"json_bytes": 123,
                    "estimated_tokens": 31}, "data": {"conditional_activity": []}}]},
            "usage": {"json_bytes": 0, "estimated_tokens": 0}
        });
        independently_recount_usage(&mut output);
        let exact = u16::try_from(serde_json::to_vec(&output).unwrap().len()).unwrap();
        let default_tokens = u64::from(rootlight_agent::batch::DEFAULT_BATCH_TOKENS);
        assert!(u64::from(exact) > default_tokens);
        assert!(output["usage"]["estimated_tokens"].as_u64().unwrap() <= default_tokens);
        let children = output["data"]["operation_results"].clone();
        let mut too_many_tokens = output.clone();
        too_many_tokens["data"]["evidence"] = json!("x".repeat(12_000));
        independently_recount_usage(&mut too_many_tokens);
        assert!(
            too_many_tokens["usage"]["estimated_tokens"]
                .as_u64()
                .unwrap()
                > default_tokens
        );
        for budget in [None, Some(json!({"max_results": 1}))] {
            let mut arguments = Value::Object(retained_input(tool.name()));
            arguments.as_object_mut().unwrap().remove("budget");
            if let Some(budget) = budget {
                arguments["budget"] = budget;
            }
            let input = decode_typed_input(tool, &arguments).unwrap();
            let limits = publication_limits(&arguments, &input).unwrap();
            assert_eq!(limits.estimated_tokens, default_tokens);
            assert_eq!(
                limits.byte_budget.maximums().tokens,
                BudgetLimits::server_ceiling().maximums().tokens
            );
            let mut accepted = output.clone();
            reconcile_published_usage(tool, &mut accepted, limits).unwrap();
            assert_eq!(accepted, output);
            assert_eq!(accepted["data"]["operation_results"], children);
            assert!(matches!(
                reconcile_published_usage(tool, &mut too_many_tokens.clone(), limits),
                Err(ToolResultError::Limit)
            ));
        }
        for ceiling in [exact, exact - 1] {
            let mut arguments = Value::Object(retained_input(tool.name()));
            arguments["budget"] = json!({"max_tokens": ceiling});
            let input = decode_typed_input(tool, &arguments).unwrap();
            let limits = publication_limits(&arguments, &input).unwrap();
            let result = reconcile_published_usage(tool, &mut output.clone(), limits);
            assert_eq!(result.is_ok(), ceiling == exact);
            if ceiling != exact {
                assert!(matches!(result, Err(ToolResultError::Limit)));
            }
        }
    }

    #[tokio::test]
    async fn current_conditional_metadata_is_preserved_and_every_retained_downgrade_is_refused() {
        for (tool, reason, versions) in [
            (
                VerticalTool::CodeLocate,
                "missing_definition",
                &[
                    "1.9", "1.8", "1.7", "1.6", "1.5", "1.4", "1.3", "1.2", "1.1", "1.0",
                ][..],
            ),
            (
                VerticalTool::SourceRead,
                "no_inventory",
                &["1.1", "1.0"][..],
            ),
        ] {
            let output = conditional_fixture(tool, reason);
            for version in std::iter::once(tool.contract_version()).chain(versions.iter().copied())
            {
                let router = ToolRouter::new(
                    StaticExecutor {
                        result: Ok(output.clone()),
                    },
                    ExposureProfile::Developer,
                )
                .unwrap();
                let result = success(
                    router
                        .handle(
                            request(
                                "tools/call",
                                json!({
                                    "name": tool.name(), "arguments": retained_input(tool.name()),
                                    "_meta": {(TOOL_CONTRACT_VERSION_META_KEY): version}
                                }),
                            ),
                            cancellation(),
                        )
                        .await,
                );
                assert_eq!(result["structuredContent"]["schema_version"], version);
                if version == tool.contract_version() {
                    assert_eq!(result["isError"], false);
                    assert_eq!(
                        result["structuredContent"]["data"]["conditional_activity"],
                        output["data"]["conditional_activity"]
                    );
                } else {
                    assert_eq!(result["isError"], true);
                    assert_eq!(
                        result["structuredContent"]["error"]["code"],
                        "PROTOCOL_MISMATCH"
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn retained_source_read_one_two_preserves_activity_and_extracted_origin() {
        let mut output = conditional_fixture(VerticalTool::SourceRead, "no_inventory");
        let source = output["data"]["chunks"][0]["source_ref"].clone();
        let mut origin = source.clone();
        origin.as_object_mut().unwrap().remove("line_hint");
        origin["span"]["file"] =
            serde_json::to_value(rootlight_ids::FileId::from_bytes([87; 20])).unwrap();
        origin["span"]["start_byte"] = json!(0);
        origin["span"]["end_byte"] = json!(4096);
        output["data"]["chunks"][0]["extracted_from"] = origin.clone();
        let expected_activity = output["data"]["conditional_activity"].clone();
        let router = ToolRouter::new(
            StaticExecutor { result: Ok(output) },
            ExposureProfile::Developer,
        )
        .unwrap();
        let result = success(
            router
                .handle(
                    request(
                        "tools/call",
                        json!({
                            "name": "source.read", "arguments": retained_input("source.read"),
                            "_meta": {(TOOL_CONTRACT_VERSION_META_KEY): "1.2"},
                        }),
                    ),
                    cancellation(),
                )
                .await,
        );
        assert_eq!(result["isError"], false);
        let output = &result["structuredContent"];
        assert_eq!(output["schema_version"], "1.2");
        assert_eq!(output["data"]["conditional_activity"], expected_activity);
        assert_eq!(output["data"]["chunks"][0]["extracted_from"], origin);
        assert_eq!(output["data"]["chunks"][0]["source_ref"], source);
        assert!(output["data"].get("total_text_bytes").is_none());
        SourceReadOutputV1_2::deserialize(output).unwrap();
    }

    #[tokio::test]
    async fn new_retained_slots_serve_exact_representable_empty_sidecars() {
        for (tool, version) in [
            (VerticalTool::CodeLocate, "1.9"),
            (VerticalTool::SourceRead, "1.1"),
        ] {
            let output = retained_output(tool.name());
            let router = ToolRouter::new(
                StaticExecutor { result: Ok(output) },
                ExposureProfile::Developer,
            )
            .unwrap();
            let result = success(router.handle(request("tools/call", json!({
                "name": tool.name(), "arguments": retained_input(tool.name()), "_meta": {(TOOL_CONTRACT_VERSION_META_KEY): version}
            })), cancellation()).await);
            assert_eq!(result["isError"], false);
            assert_eq!(result["structuredContent"]["schema_version"], version);
            assert!(
                result["structuredContent"]["data"]
                    .get("conditional_activity")
                    .is_none()
            );
        }
    }

    #[test]
    fn metadata_only_source_partiality_requires_exact_scan_warning_and_resource_truth() {
        let tool = VerticalTool::SourceRead;
        let input_value = Value::Object(retained_input(tool.name()));
        for selection in [ContractSelection::PreLabel, ContractSelection::Current] {
            let input = if selection == ContractSelection::Current {
                TypedInput::SourceReadCurrent(
                    SourceReadInputV1_3::deserialize(&input_value).unwrap(),
                )
            } else {
                decode_typed_input(tool, &input_value).unwrap()
            };
            let mut output = Value::Object(conditional_fixture(tool, "scan_incomplete"));
            output["schema_version"] = json!(selection.schema_version(tool));
            if selection == ContractSelection::Current {
                let total_text_bytes: usize = output["data"]["chunks"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|chunk| chunk["content"].as_str().unwrap().len())
                    .sum();
                output["data"]["total_text_bytes"] = json!(total_text_bytes);
            }
            output["truncated"] = json!(true);
            output["completeness"] = json!({"state": "truncated", "limiting_resources": [{"kind": "rows", "limit": null, "observed": null}], "continuation": "unavailable", "guidance": ["narrow_scope"]});
            assert!(
                output["data"]["stale_references"]
                    .as_array()
                    .unwrap()
                    .is_empty()
            );
            assert!(output["data"]["elisions"].as_array().unwrap().is_empty());
            assert!(typed_selected_output_is_valid(
                tool, selection, &input, &output
            ));
            let exact_chunks = output["data"]["chunks"].clone();
            output["warnings"][0]["message"] =
                json!("conditional activity unproven for 2 returned items");
            assert!(!typed_selected_output_is_valid(
                tool, selection, &input, &output
            ));
            output["warnings"][0]["message"] =
                json!("conditional activity unproven for 1 returned items");
            output["completeness"]["limiting_resources"][0]["kind"] = json!("source_bytes");
            assert!(!typed_selected_output_is_valid(
                tool, selection, &input, &output
            ));
            assert_eq!(output["data"]["chunks"], exact_chunks);
        }
    }

    #[tokio::test]
    async fn repo_index_retained_errors_strip_current_remediation_actions() {
        let error = PublicError::builder(
            ErrorCode::ResourceExhausted,
            "repository capacity is exhausted",
        )
        .next_action(NextAction::UpdateConfiguration {
            key: SafeLabel::parse("analysis.max_repositories")
                .expect("hard-coded configuration key is valid"),
        })
        .next_action(NextAction::DeleteRepository)
        .build()
        .expect("bounded error builds");
        let router = ToolRouter::new(
            StaticExecutor {
                result: Err(ToolExecutionError::new(error)),
            },
            ExposureProfile::Developer,
        )
        .expect("registry compiles");

        for (version, actions) in [("1.3", 2), ("1.2", 2), ("1.1", 0), ("1.0", 0)] {
            let response = router
                .handle(
                    request(
                        "tools/call",
                        json!({
                            "name": "repo.index",
                            "arguments": {"root": "C:/fixture"},
                            "_meta": {
                                (TOOL_CONTRACT_VERSION_META_KEY): version
                            }
                        }),
                    ),
                    cancellation(),
                )
                .await;
            let result = success(response);
            assert_eq!(result["isError"], true);
            assert_eq!(result["structuredContent"]["schema_version"], version);
            assert_eq!(
                result["structuredContent"]["error"]["next_actions"]
                    .as_array()
                    .map_or(0, Vec::len),
                actions
            );
        }
    }

    fn operation_status_current_output() -> Map<String, Value> {
        let Value::Object(output) = json!({
            "schema_version": "1.6",
            "data": {
                "operation": {
                    "kind": "repository_index",
                    "state": "running",
                    "stage": "analysis",
                    "progress": {
                        "completed_units": 1,
                        "total_units": 2
                    },
                    "revision": 7,
                    "started_at": "2026-07-18T00:00:00Z",
                    "deadline_unix_ms": 1800000000000u64,
                    "resources": {
                        "peak_rss_bytes": 1024,
                        "written_bytes": 512,
                        "files_examined": 3,
                        "bytes_examined": 2048,
                        "referenced_bytes": 256,
                        "newly_written_bytes": 512,
                        "reserved_memory_bytes": 4096,
                        "owned_memory_bytes": 3072,
                        "retained_durable_bytes": 768
                    }
                },
                "published_generation": null,
                "semantic_operation_id": "op1_aaaaaaaaaaaaaaaaaaaaaaaaadujjxgv",
                "index_stage": "analysis",
                "planning": {
                    "build_strategy": "dependency_directed",
                    "fallback_reason": null,
                    "estimated_analysis_units": 2,
                    "estimated_files": 1,
                    "estimated_facts": 4,
                    "estimated_cost_units": 8,
                    "estimated_durable_bytes": 1024,
                    "dependency_keys": {
                        "total": 1,
                        "samples": [{
                            "kind": "file_content",
                            "subject": rootlight_ids::FileId::from_bytes([3; 20])
                        }],
                        "complete": true
                    }
                },
                "incremental": {
                    "build_strategy": "dependency_directed",
                    "fallback_reason": null,
                    "invalidated_units": 1,
                    "changed_inputs": 1,
                    "changed_files": 1,
                    "reused_files": 2,
                    "rebuilt_files": 1,
                    "reused_facts": 8,
                    "rebuilt_facts": 4,
                    "fact_work": {
                        "planned": {
                            "groups": [{
                                "disposition": "reuse",
                                "domain": "syntax",
                                "provider_pass": "parser",
                                "cause": "complete_dependency_match",
                                "affected_files": {
                                    "total": 1,
                                    "samples": [rootlight_ids::FileId::from_bytes([3; 20])],
                                    "complete": true
                                },
                                "affected_analysis_units": {
                                    "total": 1,
                                    "samples": [rootlight_ids::FactId::from_bytes([4; 20])],
                                    "complete": true
                                }
                            }],
                            "total_groups": 1,
                            "complete": true
                        },
                        "normalized": {
                            "groups": [
                                {
                                    "disposition": "rebuild",
                                    "domain": "entities",
                                    "provider_pass": "lower",
                                    "cause": "generation_bound_lowering",
                                    "fact_count": 4,
                                    "affected_files": {
                                        "total": 1,
                                        "samples": [rootlight_ids::FileId::from_bytes([3; 20])],
                                        "complete": true
                                    },
                                    "affected_analysis_units": {
                                        "total": 1,
                                        "samples": [rootlight_ids::FactId::from_bytes([4; 20])],
                                        "complete": true
                                    }
                                },
                                {
                                    "disposition": "reuse",
                                    "domain": "occurrences",
                                    "provider_pass": "parser",
                                    "cause": "complete_dependency_match",
                                    "fact_count": 8,
                                    "affected_files": {
                                        "total": 1,
                                        "samples": [rootlight_ids::FileId::from_bytes([3; 20])],
                                        "complete": true
                                    },
                                    "affected_analysis_units": {
                                        "total": 1,
                                        "samples": [rootlight_ids::FactId::from_bytes([4; 20])],
                                        "complete": true
                                    }
                                }
                            ],
                            "total_groups": 2,
                            "complete": true
                        }
                    }
                },
                "error": {
                    "code": "RESOURCE_EXHAUSTED",
                    "message": "repository capacity is exhausted",
                    "retryable": false,
                    "retry_after_ms": null,
                    "repository": null,
                    "operation": null,
                    "generation": null,
                    "details": {},
                    "next_actions": [
                        {
                            "action": "update_configuration",
                            "key": "analysis.max_repositories"
                        },
                        {
                            "action": "delete_repository"
                        }
                    ]
                },
                "retry_after_ms": 50
            }
        }) else {
            panic!("operation fixture is an object");
        };
        output
    }

    #[tokio::test]
    async fn operation_status_serves_current_and_six_retained_minor_contracts() {
        let router = ToolRouter::new(
            StaticExecutor {
                result: Ok(operation_status_current_output()),
            },
            ExposureProfile::Developer,
        )
        .expect("registry compiles");

        for (
            version,
            deadline,
            planning,
            retained_durable,
            incremental,
            referenced,
            fact_work,
            actions,
        ) in [
            ("1.6", true, true, true, true, true, true, 2),
            ("1.5", false, true, true, true, true, true, 2),
            ("1.4", false, false, true, true, true, true, 2),
            ("1.3", false, false, true, true, true, true, 2),
            ("1.2", false, false, true, true, true, false, 0),
            ("1.1", false, false, false, true, true, false, 0),
            ("1.0", false, false, false, false, false, false, 0),
        ] {
            let response = router
                .handle(
                    request(
                        "tools/call",
                        json!({
                            "name": "operation.status",
                            "arguments": {
                                "operation_id": "op1_aaaaaaaaaaaaaaaaaaaaaaaaadujjxgv"
                            },
                            "_meta": {
                                (TOOL_CONTRACT_VERSION_META_KEY): version
                            }
                        }),
                    ),
                    cancellation(),
                )
                .await;
            let result = success(response);
            assert_eq!(result["isError"], false);
            assert_eq!(result["structuredContent"]["schema_version"], version);
            let data = &result["structuredContent"]["data"];
            let resources = &data["operation"]["resources"];
            assert_eq!(
                data["operation"].get("deadline_unix_ms").is_some(),
                deadline
            );
            assert_eq!(data.get("planning").is_some(), planning);
            assert_eq!(
                resources.get("retained_durable_bytes").is_some(),
                retained_durable
            );
            assert_eq!(data.get("incremental").is_some(), incremental);
            assert_eq!(resources.get("referenced_bytes").is_some(), referenced);
            assert_eq!(
                data.get("incremental")
                    .and_then(|incremental| incremental.get("fact_work"))
                    .is_some(),
                fact_work
            );
            assert_eq!(
                data["error"]["next_actions"].as_array().map_or(0, Vec::len),
                actions
            );
        }
    }

    fn operation_status_trace_entry() -> Value {
        json!({
            "target": {
                "kind": "input",
                "value": {
                    "kind": "file_content",
                    "subject": rootlight_ids::FileId::from_bytes([3; 20])
                }
            },
            "action": "changed",
            "reason": {"kind": "input_transition", "value": "added"},
            "via": null
        })
    }

    fn operation_status_output_with_trace(trace: Value) -> Map<String, Value> {
        let mut output = operation_status_current_output();
        output
            .get_mut("data")
            .and_then(|data| data.get_mut("incremental"))
            .and_then(Value::as_object_mut)
            .unwrap()
            .insert("invalidation_trace".into(), trace);
        output
    }

    async fn call_operation_status(
        router: &ToolRouter<StaticExecutor>,
        version: &str,
    ) -> HandlerResponse {
        router
            .handle(
                request(
                    "tools/call",
                    json!({
                        "name": "operation.status",
                        "arguments": {
                            "operation_id": "op1_aaaaaaaaaaaaaaaaaaaaaaaaadujjxgv"
                        },
                        "_meta": {(TOOL_CONTRACT_VERSION_META_KEY): version}
                    }),
                ),
                cancellation(),
            )
            .await
    }

    #[tokio::test]
    async fn operation_status_retains_current_parser_routes_and_projects_legacy_trace_prefix() {
        let parser_route = json!({
            "kind": "file_parser_route",
            "subject": rootlight_ids::FileId::from_bytes([3; 20])
        });
        let mut target_route = operation_status_trace_entry();
        target_route["target"]["value"] = parser_route.clone();
        let mut reason_route = operation_status_trace_entry();
        reason_route["reason"] =
            json!({"kind": "artifact_dependency_changed", "value": parser_route});
        let mut via_route = operation_status_trace_entry();
        via_route["via"] = json!({"kind": "input", "value": parser_route});
        let contract = ToolContract::compile(VerticalTool::OperationStatus).unwrap();
        let input = decode_typed_input(
            VerticalTool::OperationStatus,
            &json!({
                "operation_id": "op1_aaaaaaaaaaaaaaaaaaaaaaaaadujjxgv"
            }),
        )
        .unwrap();

        for unsupported in [target_route, reason_route, via_route] {
            for prefix_len in [0, 1] {
                for complete in [false, true] {
                    let mut entries = vec![operation_status_trace_entry(); prefix_len];
                    entries.push(unsupported.clone());
                    entries.push(operation_status_trace_entry());
                    let total_entries = entries.len() + usize::from(!complete);
                    let trace = json!({
                        "version": "1.0",
                        "entries": entries,
                        "total_entries": total_entries,
                        "complete": complete
                    });
                    let router = ToolRouter::new(
                        StaticExecutor {
                            result: Ok(operation_status_output_with_trace(trace.clone())),
                        },
                        ExposureProfile::Developer,
                    )
                    .unwrap();

                    for version in ["1.6", "1.5", "1.4", "1.3", "1.2", "1.1", "1.0"] {
                        let result = success(call_operation_status(&router, version).await);
                        assert_eq!(result["isError"], false, "{version}");
                        let output = &result["structuredContent"];
                        assert_eq!(output["schema_version"], version);
                        let selection =
                            ContractSelection::select(&contract, Some(version)).unwrap();
                        assert!(contract.output_validator(selection).is_valid(output));
                        assert!(typed_selected_output_is_valid(
                            VerticalTool::OperationStatus,
                            selection,
                            &input,
                            output
                        ));
                        if version == "1.0" {
                            assert!(output["data"].get("incremental").is_none());
                        } else if version == "1.6" {
                            assert_eq!(output["data"]["incremental"]["invalidation_trace"], trace);
                        } else {
                            assert_eq!(
                                output["data"]["incremental"]["invalidation_trace"],
                                json!({
                                    "version": "1.0",
                                    "entries": vec![operation_status_trace_entry(); prefix_len],
                                    "total_entries": total_entries,
                                    "complete": false
                                }),
                                "{version}"
                            );
                        }
                        let text = result["content"][0]["text"].as_str().unwrap();
                        assert_eq!(serde_json::from_str::<Value>(text).unwrap(), *output);
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn operation_status_preserves_representable_trace_completeness_for_retained_callers() {
        for complete in [false, true] {
            let trace = json!({
                "version": "1.0",
                "entries": [operation_status_trace_entry()],
                "total_entries": if complete { 1 } else { 3 },
                "complete": complete
            });
            let router = ToolRouter::new(
                StaticExecutor {
                    result: Ok(operation_status_output_with_trace(trace.clone())),
                },
                ExposureProfile::Developer,
            )
            .unwrap();
            for version in ["1.6", "1.5", "1.4", "1.3", "1.2", "1.1"] {
                let result = success(call_operation_status(&router, version).await);
                assert_eq!(result["isError"], false, "{version}");
                assert_eq!(
                    result["structuredContent"]["data"]["incremental"]["invalidation_trace"],
                    trace
                );
            }
        }
    }

    #[tokio::test]
    async fn operation_status_rejects_invalid_trace_suffix_before_retained_projection() {
        let mut parser_route = operation_status_trace_entry();
        parser_route["target"]["value"]["kind"] = json!("file_parser_route");
        let valid_trace = json!({
            "version": "1.0",
            "entries": [operation_status_trace_entry(), parser_route, operation_status_trace_entry()],
            "total_entries": 3,
            "complete": true
        });
        let mut unknown_input = valid_trace.clone();
        unknown_input["entries"][2]["target"]["value"]["kind"] = json!("undeclared_input");
        let mut unknown_action = valid_trace.clone();
        unknown_action["entries"][2]["action"] = json!("undeclared_action");
        let mut extra_field = valid_trace.clone();
        extra_field["entries"][2]["undeclared_field"] = json!(true);
        let mut empty_version = valid_trace.clone();
        empty_version["version"] = json!("");
        let mut oversized = valid_trace;
        let entries = oversized["entries"].as_array_mut().unwrap();
        entries.extend(vec![operation_status_trace_entry(); 6]);
        oversized["total_entries"] = json!(9);

        for trace in [
            unknown_input,
            unknown_action,
            extra_field,
            empty_version,
            oversized,
        ] {
            let router = ToolRouter::new(
                StaticExecutor {
                    result: Ok(operation_status_output_with_trace(trace)),
                },
                ExposureProfile::Developer,
            )
            .unwrap();
            for version in ["1.6", "1.5", "1.4", "1.3", "1.2", "1.1", "1.0"] {
                assert!(
                    matches!(
                        call_operation_status(&router, version).await,
                        HandlerResponse::Error {
                            code: INTERNAL_ERROR,
                            ..
                        }
                    ),
                    "{version}"
                );
            }
        }
    }

    #[tokio::test]
    async fn repo_status_serves_current_and_retained_minor_contracts() {
        let mut output = retained_output("repo.status");
        output.insert("schema_version".to_owned(), Value::String("1.2".to_owned()));
        let data = output
            .get_mut("data")
            .and_then(Value::as_object_mut)
            .expect("repo.status fixture contains data");
        data.insert("retained_durable_bytes".to_owned(), json!(768));
        data.insert(
            "logical_snapshot".to_owned(),
            json!({
                "schema_version": "1.0",
                "hash": "b3_rc6zkrxh5srdoiia2cydtoqh5ug2jyctujxicstuvgf2yz377y5zl6hbcu"
            }),
        );
        let router = ToolRouter::new(
            StaticExecutor { result: Ok(output) },
            ExposureProfile::Developer,
        )
        .expect("registry compiles");

        for (version, retained_durable, logical_snapshot) in [
            ("1.2", true, true),
            ("1.1", true, false),
            ("1.0", false, false),
        ] {
            let response = router
                .handle(
                    request(
                        "tools/call",
                        json!({
                            "name": "repo.status",
                            "arguments": {
                                "repository": {
                                    "repository_id":
                                        "repo1_3hhm6hhk3shhmievg6ra3yjlhp2wuv5v"
                                }
                            },
                            "_meta": {
                                (TOOL_CONTRACT_VERSION_META_KEY): version
                            }
                        }),
                    ),
                    cancellation(),
                )
                .await;
            let result = success(response);
            assert_eq!(result["isError"], false);
            assert_eq!(result["structuredContent"]["schema_version"], version);
            assert_eq!(
                result["structuredContent"]["data"]
                    .get("retained_durable_bytes")
                    .is_some(),
                retained_durable
            );
            assert_eq!(
                result["structuredContent"]["data"]
                    .get("logical_snapshot")
                    .is_some(),
                logical_snapshot
            );
        }
    }

    #[tokio::test]
    async fn progress_tokens_and_forbidden_tasks_share_transport_validation() {
        let router = ToolRouter::new(FixtureExecutor::default(), ExposureProfile::Developer)
            .expect("registry compiles");
        let list = router
            .handle(
                request(
                    "tools/list",
                    json!({"_meta": {"progressToken": 7, "vendor.example/trace": true}}),
                ),
                cancellation(),
            )
            .await;
        assert!(matches!(list, HandlerResponse::Success(_)));

        let invalid_meta = router
            .handle(
                request(
                    "tools/call",
                    json!({
                        "name": "repo.index",
                        "arguments": {"root": "C:/fixture"},
                        "_meta": {"progressToken": {}}
                    }),
                ),
                cancellation(),
            )
            .await;
        assert!(matches!(
            invalid_meta,
            HandlerResponse::Error {
                code: INVALID_PARAMS,
                ..
            }
        ));

        let task = router
            .handle(
                request(
                    "tools/call",
                    json!({
                        "name": "repo.index",
                        "arguments": {"root": "C:/fixture"},
                        "task": {"ttl": 1000}
                    }),
                ),
                cancellation(),
            )
            .await;
        assert!(matches!(
            task,
            HandlerResponse::Error {
                code: METHOD_NOT_FOUND,
                ..
            }
        ));
        assert_eq!(router.executor.calls.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn cancellation_wins_entry_and_post_execution_early_responses() {
        let router = ToolRouter::new(FixtureExecutor::default(), ExposureProfile::Developer)
            .expect("registry compiles");
        let response = router
            .handle(request("tools/call", Value::Null), cancelled())
            .await;
        assert!(matches!(response, HandlerResponse::Cancelled));
        assert_eq!(router.executor.calls.load(Ordering::Relaxed), 0);

        let (sender, receiver) = watch::channel(false);
        let router = ToolRouter::new(
            CancellingExecutor {
                sender,
                error: ToolExecutionError::new(checked_not_found()),
            },
            ExposureProfile::Developer,
        )
        .expect("registry compiles");
        let response = router
            .handle(
                request(
                    "tools/call",
                    json!({"name": "repo.index", "arguments": {"root": "C:/fixture"}}),
                ),
                RequestCancellation { receiver },
            )
            .await;
        assert!(matches!(response, HandlerResponse::Cancelled));
    }

    #[test]
    fn typed_output_validation_rejects_source_shaped_public_errors() {
        let contract =
            ToolContract::compile(VerticalTool::OperationStatus).expect("contract compiles");
        let output = json!({
            "schema_version": "1.6",
            "data": {
                "operation": {
                    "kind": "repository_index",
                    "state": "failed",
                    "stage": "failed",
                    "progress": {
                        "completed_units": 0,
                        "total_units": null
                    },
                    "revision": 1,
                    "started_at": "2026-07-18T00:00:00Z",
                    "deadline_unix_ms": null,
                    "resources": {
                        "peak_rss_bytes": 0,
                        "written_bytes": 0,
                        "files_examined": 0,
                        "referenced_bytes": 0,
                        "newly_written_bytes": 0,
                        "retained_durable_bytes": 0,
                        "reserved_memory_bytes": 0,
                        "owned_memory_bytes": 0
                    }
                },
                "published_generation": null,
                "error": {
                    "code": "INTERNAL",
                    "message": "C:\\Users\\person\\secret.rs",
                    "retryable": false,
                    "retry_after_ms": null,
                    "repository": null,
                    "operation": null,
                    "generation": null,
                    "details": {},
                    "next_actions": []
                },
                "retry_after_ms": null
            }
        });

        assert!(contract.output_validator.is_valid(&output));
        assert!(!typed_output_is_valid(
            VerticalTool::OperationStatus,
            &TypedInput::Other,
            &output
        ));
    }

    #[test]
    fn repo_index_fixture_decodes_as_the_typed_output() {
        serde_json::from_value::<RepoIndexOutputV1_0>(json!({
            "schema_version": "1.0",
            "data": {
                "repository_id": "repo1_3hhm6hhk3shhmievg6ra3yjlhp2wuv5v",
                "operation_id": "op1_aaaaaaaaaaaaaaaaaaaaaaaaadujjxgv",
                "accepted_plan": {
                    "scope": "repository",
                    "mode": "auto",
                    "providers": [],
                    "parent_generation": null,
                    "estimated_disk_bytes": 0
                },
                "state": "queued",
                "published_generation": null,
                "diagnostics": []
            }
        }))
        .expect("fixture satisfies the typed repo.index output");
    }

    #[tokio::test]
    async fn deep_repository_index_reaches_the_executor() {
        let router = ToolRouter::new(FixtureExecutor::default(), ExposureProfile::Developer)
            .expect("registry compiles");
        let response = router
            .handle(
                request(
                    "tools/call",
                    json!({
                        "name": "repo.index",
                        "arguments": {
                            "root": "C:/fixture",
                            "mode": "deep",
                            "detached": false
                        }
                    }),
                ),
                cancellation(),
            )
            .await;
        let result = success(response);

        assert_eq!(result["isError"], false);
        assert_eq!(router.executor.calls.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn clean_rebuild_input_is_rejected_by_every_retained_repo_index_contract() {
        let router = ToolRouter::new(FixtureExecutor::default(), ExposureProfile::Developer)
            .expect("registry compiles");
        let current = success(
            router
                .handle(
                    request(
                        "tools/call",
                        json!({
                            "name": "repo.index",
                            "arguments": {
                                "root": "C:/fixture",
                                "mode": "rebuild"
                            }
                        }),
                    ),
                    cancellation(),
                )
                .await,
        );
        assert_eq!(current["isError"], false);
        assert_eq!(current["structuredContent"]["schema_version"], "1.3");
        assert_eq!(router.executor.calls.load(Ordering::Relaxed), 1);

        for version in ["1.2", "1.1", "1.0"] {
            let retained = success(
                router
                    .handle(
                        request(
                            "tools/call",
                            json!({
                                "name": "repo.index",
                                "arguments": {
                                    "root": "C:/fixture",
                                    "mode": "rebuild"
                                },
                                "_meta": {
                                    (TOOL_CONTRACT_VERSION_META_KEY): version
                                }
                            }),
                        ),
                        cancellation(),
                    )
                    .await,
            );
            assert_eq!(retained["isError"], true);
            assert_eq!(retained["structuredContent"]["schema_version"], version);
            assert_eq!(
                retained["structuredContent"]["error"]["code"],
                "INVALID_ARGUMENT"
            );
        }
        assert_eq!(router.executor.calls.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn clean_rebuild_status_is_retained_in_one_four_and_stripped_from_older_versions() {
        let Value::Object(output) = json!({
            "schema_version": "1.5",
            "data": {
                "operation": {
                    "kind": "repository_index",
                    "state": "running",
                    "stage": "analysis",
                    "progress": {
                        "completed_units": 1,
                        "total_units": 2
                    },
                    "revision": 7,
                    "started_at": "2026-07-18T00:00:00Z",
                    "resources": {
                        "peak_rss_bytes": 1024,
                        "written_bytes": 512,
                        "files_examined": 3,
                        "bytes_examined": 2048,
                        "referenced_bytes": 256,
                        "newly_written_bytes": 512,
                        "reserved_memory_bytes": 4096,
                        "owned_memory_bytes": 3072,
                        "retained_durable_bytes": 768
                    }
                },
                "published_generation": null,
                "semantic_operation_id": "op1_aaaaaaaaaaaaaaaaaaaaaaaaadujjxgv",
                "index_stage": "analysis",
                "incremental": {
                    "build_strategy": "clean_rebuild",
                    "fallback_reason": null,
                    "invalidated_units": 3,
                    "changed_inputs": 3,
                    "changed_files": 3,
                    "reused_files": 0,
                    "rebuilt_files": 3,
                    "reused_facts": 0,
                    "rebuilt_facts": 12
                },
                "error": null,
                "retry_after_ms": 50
            }
        }) else {
            panic!("operation fixture is an object");
        };
        let router = ToolRouter::new(
            StaticExecutor { result: Ok(output) },
            ExposureProfile::Developer,
        )
        .expect("registry compiles");

        for version in ["1.5", "1.4", "1.3", "1.2", "1.1", "1.0"] {
            let result = success(
                router
                    .handle(
                        request(
                            "tools/call",
                            json!({
                                "name": "operation.status",
                                "arguments": {
                                    "operation_id": "op1_aaaaaaaaaaaaaaaaaaaaaaaaadujjxgv"
                                },
                                "_meta": {
                                    (TOOL_CONTRACT_VERSION_META_KEY): version
                                }
                            }),
                        ),
                        cancellation(),
                    )
                    .await,
            );
            assert_eq!(result["isError"], false);
            assert_eq!(result["structuredContent"]["schema_version"], version);
            if matches!(version, "1.5" | "1.4") {
                assert_eq!(
                    result["structuredContent"]["data"]["incremental"]["build_strategy"],
                    "clean_rebuild"
                );
                assert_eq!(
                    result["structuredContent"]["data"]["incremental"]["reused_files"],
                    0
                );
                assert_eq!(
                    result["structuredContent"]["data"]["incremental"]["reused_facts"],
                    0
                );
            } else {
                assert!(
                    result["structuredContent"]["data"]
                        .get("incremental")
                        .is_none()
                );
            }
        }
    }

    #[tokio::test]
    async fn invalid_server_output_fails_as_a_protocol_internal_error() {
        let router = ToolRouter::new(FixtureExecutor::default(), ExposureProfile::Developer)
            .expect("registry compiles");
        let response = router
            .handle(
                request(
                    "tools/call",
                    json!({
                        "name": "source.read",
                        "arguments": retained_input("source.read")
                    }),
                ),
                cancellation(),
            )
            .await;
        assert!(matches!(
            response,
            HandlerResponse::Error {
                code: INTERNAL_ERROR,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn source_aggregate_mismatch_is_a_protocol_internal_error() {
        let mut output = retained_output("source.read");
        output["data"]["total_source_bytes"] = json!(9);
        let router = ToolRouter::new(
            StaticExecutor { result: Ok(output) },
            ExposureProfile::Developer,
        )
        .expect("registry compiles");
        let response = router
            .handle(
                request(
                    "tools/call",
                    json!({
                        "name": "source.read",
                        "arguments": retained_input("source.read")
                    }),
                ),
                cancellation(),
            )
            .await;
        assert!(matches!(
            response,
            HandlerResponse::Error {
                code: INTERNAL_ERROR,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn oversized_valid_source_output_becomes_a_bounded_tool_error() {
        let mut output = retained_output("source.read");
        output.insert("schema_version".into(), json!("1.2"));
        let source_bytes = 200_000usize;
        output["data"]["chunks"][0]["content"] = json!("\"".repeat(source_bytes));
        output["data"]["chunks"][0]["end_byte"] = json!(source_bytes);
        output["data"]["chunks"][0]["source_ref"]["span"]["end_byte"] = json!(source_bytes);
        output["data"]["total_source_bytes"] = json!(source_bytes);
        output["usage"]["source_bytes"] = json!(source_bytes);
        assert!(
            !serialized_json_fits(&Value::Object(output.clone()), MAX_TOOL_STRUCTURED_BYTES),
            "fixture crosses the mirror-safe structured budget"
        );
        serde_json::from_value::<SourceReadOutputV1_2>(Value::Object(output.clone()))
            .expect("oversized fixture remains a valid typed source response");

        let router = ToolRouter::new(
            StaticExecutor { result: Ok(output) },
            ExposureProfile::Developer,
        )
        .expect("registry compiles");
        let mut input = retained_input("source.read");
        input["references"][0]["source_ref"]["span"]["end_byte"] = json!(source_bytes);
        let response = router
            .handle(
                request(
                    "tools/call",
                    json!({
                        "name": "source.read",
                        "arguments": input
                    }),
                ),
                cancellation(),
            )
            .await;
        let result = success(response);
        assert_eq!(result["isError"], true);
        assert_eq!(
            result["structuredContent"]["error"]["code"],
            "RESOURCE_EXHAUSTED"
        );
        serde_json::from_value::<SourceReadOutputV1_4>(result["structuredContent"].clone())
            .expect("resource error uses the source.read output contract");
        assert!(serialized_json_fits(&result, MAX_TOOL_RESULT_BYTES));
        let mirror: Value = serde_json::from_str(
            result["content"][0]["text"]
                .as_str()
                .expect("tool error has a text mirror"),
        )
        .expect("tool error mirror is JSON");
        assert_eq!(mirror, result["structuredContent"]);
    }

    fn listed_tool_names(result: &Map<String, Value>) -> Vec<&str> {
        result["tools"]
            .as_array()
            .expect("tools/list returns an array")
            .iter()
            .map(|tool| tool["name"].as_str().expect("tool has a name"))
            .collect()
    }

    #[tokio::test]
    async fn scout_session_tools_list_exposes_exactly_the_nine_scout_tools() {
        let router = ToolRouter::new(FixtureExecutor::default(), ExposureProfile::Scout)
            .expect("registry compiles");
        let response = router
            .handle(request("tools/list", json!({})), cancellation())
            .await;
        assert_eq!(
            listed_tool_names(&success(response)),
            [
                "repo.status",
                "code.locate",
                "symbol.explain",
                "context.pack",
                "source.read",
                "query.batch",
                "source.find",
                "code.occurrences",
                "source.editorconfig",
            ]
        );
    }

    #[tokio::test]
    async fn editorconfig_router_admits_whole_files_and_preserves_typed_unknown() {
        let tool = "source.editorconfig";
        let router = ToolRouter::new(
            StaticExecutor {
                result: Ok(retained_output(tool)),
            },
            ExposureProfile::Scout,
        )
        .expect("registry compiles");
        let accepted = router
            .handle(
                request(
                    "tools/call",
                    json!({
                        "name": tool, "arguments": source_editorconfig_tests::input()
                    }),
                ),
                cancellation(),
            )
            .await;
        let accepted = success(accepted);
        assert_eq!(accepted["isError"], false);
        assert_eq!(
            accepted["structuredContent"]["data"]["outcome"]["reason"]["kind"],
            "unobserved_ancestry"
        );

        let mut invalid = source_editorconfig_tests::input();
        invalid["source"]["span"]["start_byte"] = json!(1);
        let rejected = router
            .handle(
                request("tools/call", json!({"name": tool, "arguments": invalid})),
                cancellation(),
            )
            .await;
        let rejected = success(rejected);
        assert_eq!(rejected["isError"], true);
        assert_eq!(
            rejected["structuredContent"]["error"]["code"],
            "INVALID_ARGUMENT"
        );
    }

    #[tokio::test]
    async fn scout_session_rejects_a_developer_only_call() {
        let router = ToolRouter::new(FixtureExecutor::default(), ExposureProfile::Scout)
            .expect("registry compiles");
        let response = router
            .handle(
                request(
                    "tools/call",
                    json!({"name": "query.advanced", "arguments": {}}),
                ),
                cancellation(),
            )
            .await;
        assert!(matches!(
            response,
            HandlerResponse::Error {
                code: INVALID_PARAMS,
                ..
            }
        ));
        assert_eq!(router.executor.calls.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn negotiated_profile_change_updates_tools_list() {
        let (sender, receiver) = watch::channel(ExposureProfile::Developer);
        let router = ToolRouter::with_shared_profile(
            FixtureExecutor::default(),
            receiver,
            ExposureProfile::Developer,
        )
        .expect("registry compiles");

        let developer = router
            .handle(request("tools/list", json!({})), cancellation())
            .await;
        assert_eq!(listed_tool_names(&success(developer)).len(), 22);

        // A negotiated profile change is observed without recompiling contracts.
        sender.send_replace(ExposureProfile::Scout);
        let scout = router
            .handle(request("tools/list", json!({})), cancellation())
            .await;
        assert_eq!(listed_tool_names(&success(scout)).len(), 9);
    }

    #[tokio::test]
    async fn ceiling_clamps_a_higher_negotiated_profile() {
        // The shared state holds Developer, but the server policy ceiling is
        // Scout; discovery must never widen past the ceiling.
        let (_sender, receiver) = watch::channel(ExposureProfile::Developer);
        let router = ToolRouter::with_shared_profile(
            FixtureExecutor::default(),
            receiver,
            ExposureProfile::Scout,
        )
        .expect("registry compiles");
        let response = router
            .handle(request("tools/list", json!({})), cancellation())
            .await;
        assert_eq!(listed_tool_names(&success(response)).len(), 9);
    }

    use rootlight_mcp_contract::context::{ContextSeedSelector, QueryPredicate, QueryValue};
    use rootlight_mcp_contract::vertical::{EntityKind, RepositoryIdSelector};

    fn selector() -> RepositorySelector {
        RepositorySelector::ById(RepositoryIdSelector {
            repository_id: "repo1_3hhm6hhk3shhmievg6ra3yjlhp2wuv5v"
                .parse()
                .expect("valid repository id"),
        })
    }

    fn batch_operation(id: &str, tool: BatchTool, depends_on: Option<Vec<&str>>) -> BatchOperation {
        BatchOperation {
            id: id.to_owned(),
            tool,
            depends_on: depends_on.map(|names| names.into_iter().map(str::to_owned).collect()),
            arguments: rootlight_mcp_contract::context::BatchArguments::new(),
            local_budget: None,
        }
    }

    fn batch_input(operations: Vec<BatchOperation>) -> QueryBatchInput {
        QueryBatchInput {
            repository: selector(),
            generation: None,
            operations,
            failure_policy: None,
            budget: None,
            response_profile: None,
            explain: None,
        }
    }

    #[test]
    fn batch_with_unique_ids_and_acyclic_graph_is_valid() {
        let input = batch_input(vec![
            batch_operation("find", BatchTool::CodeLocate, None),
            batch_operation("explain", BatchTool::SymbolExplain, Some(vec!["find"])),
        ]);
        assert!(batch_invariants_are_valid(
            &input,
            ExposureProfile::Developer
        ));
    }

    #[test]
    fn batch_with_duplicate_operation_ids_is_rejected() {
        let input = batch_input(vec![
            batch_operation("dup", BatchTool::CodeLocate, None),
            batch_operation("dup", BatchTool::SymbolExplain, None),
        ]);
        assert!(!batch_invariants_are_valid(
            &input,
            ExposureProfile::Developer
        ));
    }

    #[test]
    fn batch_with_dependency_cycle_is_rejected() {
        let input = batch_input(vec![
            batch_operation("a", BatchTool::CodeLocate, Some(vec!["b"])),
            batch_operation("b", BatchTool::SymbolExplain, Some(vec!["a"])),
        ]);
        assert!(!batch_invariants_are_valid(
            &input,
            ExposureProfile::Developer
        ));
    }

    #[test]
    fn batch_with_unknown_dependency_is_rejected() {
        let input = batch_input(vec![batch_operation(
            "a",
            BatchTool::CodeLocate,
            Some(vec!["missing"]),
        )]);
        assert!(!batch_invariants_are_valid(
            &input,
            ExposureProfile::Developer
        ));
    }

    #[test]
    fn batch_subtool_hidden_by_profile_is_rejected() {
        // symbol.relationships is batch-allowed but not exposed under scout.
        let input = batch_input(vec![batch_operation(
            "rel",
            BatchTool::SymbolRelationships,
            None,
        )]);
        assert!(!batch_invariants_are_valid(&input, ExposureProfile::Scout));
        assert!(batch_invariants_are_valid(
            &input,
            ExposureProfile::Developer
        ));
    }

    #[test]
    fn batch_binding_must_reference_declared_dependency() {
        let mut arguments = Map::new();
        arguments.insert(
            "symbol_ids".to_owned(),
            json!([{ "$from": "find", "source": "symbol_id", "index": 0 }]),
        );
        let mut declared = batch_operation("explain", BatchTool::SymbolExplain, Some(vec!["find"]));
        declared.arguments = arguments
            .clone()
            .try_into()
            .expect("test operation arguments contain a valid typed binding");
        let valid = batch_input(vec![
            batch_operation("find", BatchTool::CodeLocate, None),
            declared,
        ]);
        assert!(batch_invariants_are_valid(
            &valid,
            ExposureProfile::Developer
        ));

        let mut undeclared = batch_operation("explain", BatchTool::SymbolExplain, None);
        undeclared.arguments = arguments
            .try_into()
            .expect("test operation arguments contain a valid typed binding");
        let invalid = batch_input(vec![
            batch_operation("find", BatchTool::CodeLocate, None),
            undeclared,
        ]);
        assert!(!batch_invariants_are_valid(
            &invalid,
            ExposureProfile::Developer
        ));
    }

    #[test]
    fn dependent_batch_binding_passes_public_admission() {
        let validator =
            MaterializedToolValidator::compile().expect("checked contracts compile once");
        let arguments = json!({
            "repository": selector(),
            "generation": "active",
            "operations": [
                {
                    "id": "find",
                    "tool": "code.locate",
                    "arguments": {
                        "query": "createApp",
                        "search_modes": ["exact"]
                    }
                },
                {
                    "id": "explain",
                    "tool": "symbol.explain",
                    "depends_on": ["find"],
                    "arguments": {
                        "symbol_ids": [
                            {"$from": "find", "source": "symbol_id", "index": 0}
                        ]
                    }
                }
            ]
        });
        let arguments = arguments
            .as_object()
            .expect("batch arguments are an object");

        validator
            .validate(
                VerticalTool::QueryBatch,
                arguments,
                ExposureProfile::Developer,
            )
            .expect("declared typed binding passes public batch admission");
    }

    fn advanced_input(query: QueryAstNode) -> QueryAdvancedInput {
        QueryAdvancedInput {
            repository: selector(),
            generation: None,
            query,
            parameters: None,
            explain: None,
            max_results: None,
            max_depth: None,
            cost_limit: None,
            cursor: None,
        }
    }

    fn scan() -> QueryAstNode {
        QueryAstNode::Scan {
            entity: EntityKind::Function,
            filter: None,
        }
    }

    fn nested_filters(depth: usize) -> QueryAstNode {
        let mut node = scan();
        for _ in 0..depth {
            node = QueryAstNode::Filter {
                input: Box::new(node),
                predicate: QueryPredicate::Equals {
                    field: "name".to_owned(),
                    value: QueryValue::Boolean(true),
                },
            };
        }
        node
    }

    #[test]
    fn advanced_simple_scan_is_valid() {
        assert!(advanced_invariants_are_valid(&advanced_input(scan())));
    }

    #[test]
    fn source_kind_scan_admission_is_versioned() {
        let tool = VerticalTool::QueryAdvanced;
        for (minor, schema) in [
            (0, tool.fifth_legacy_input_schema_json().unwrap()),
            (1, tool.fourth_legacy_input_schema_json().unwrap()),
            (2, tool.third_legacy_input_schema_json().unwrap()),
            (3, tool.second_legacy_input_schema_json().unwrap()),
            (4, tool.legacy_input_schema_json().unwrap()),
            (5, tool.previous_input_schema_json().unwrap()),
            (6, tool.pre_label_input_schema_json().unwrap()),
            (7, tool.input_schema_json()),
        ] {
            let schema: Value = serde_json::from_str(schema).expect("valid schema");
            let validator = jsonschema::draft202012::new(&schema).expect("schema compiles");
            for (kind, minimum) in [
                ("function", 0),
                ("style_rule", 1),
                ("keyframes", 1),
                ("markup_element", 1),
                ("markup_attribute", 1),
                ("database_object", 2),
                ("event", 3),
                ("error_declaration", 3),
                ("modifier", 3),
                ("document_section", 4),
                ("link_definition", 4),
                ("import", 5),
                ("export", 5),
                ("build_target", 6),
                ("statement_label", 7),
            ] {
                let mut input = Value::Object(retained_input(tool.name()));
                input["query"] = json!({"op": "scan", "entity": kind});
                assert_eq!(
                    validator.is_valid(&input),
                    minor >= minimum,
                    "{kind} 1.{minor}"
                );
                let typed: QueryAdvancedInput = serde_json::from_value(input).expect("typed scan");
                assert!(advanced_invariants_are_valid(&typed));
            }
        }
    }

    #[test]
    fn advanced_ast_exceeding_max_depth_is_rejected() {
        // Scan plus five filters nests to depth six, above the ceiling of five.
        assert!(!advanced_invariants_are_valid(&advanced_input(
            nested_filters(5)
        )));
        assert!(advanced_invariants_are_valid(&advanced_input(
            nested_filters(4)
        )));
    }

    #[test]
    fn advanced_cost_limit_bounds_the_static_estimate() {
        let mut tight = advanced_input(scan());
        tight.cost_limit = Some(1);
        assert!(!advanced_invariants_are_valid(&tight));
        assert_eq!(
            advanced_invariant_error(&tight).map(|error| error.code()),
            Some(ErrorCode::CostLimit)
        );
        let mut generous = advanced_input(scan());
        generous.cost_limit = Some(1_000);
        assert!(advanced_invariants_are_valid(&generous));
    }

    #[test]
    fn advanced_parameter_failures_are_rejected_before_execution() {
        let mut input = advanced_input(QueryAstNode::Scan {
            entity: EntityKind::Function,
            filter: Some(Box::new(QueryPredicate::Equals {
                field: "name".to_owned(),
                value: QueryValue::Parameter {
                    name: "needle".to_owned(),
                },
            })),
        });
        assert_eq!(
            advanced_invariant_error(&input).map(|error| error.code()),
            Some(ErrorCode::InvalidArgument)
        );

        input.parameters = Some(std::collections::BTreeMap::from([(
            "needle".to_owned(),
            QueryValue::Integer(7),
        )]));
        assert_eq!(
            advanced_invariant_error(&input).map(|error| error.code()),
            Some(ErrorCode::TypeMismatch)
        );

        input.parameters = Some(std::collections::BTreeMap::from([
            (
                "needle".to_owned(),
                QueryValue::Text("handle_request".to_owned()),
            ),
            ("unused".to_owned(), QueryValue::Boolean(true)),
        ]));
        assert_eq!(
            advanced_invariant_error(&input).map(|error| error.code()),
            Some(ErrorCode::InvalidArgument)
        );
    }

    #[tokio::test]
    async fn forbidden_operator_uses_authoritative_mapping() {
        let router = ToolRouter::new(FixtureExecutor::default(), ExposureProfile::Developer)
            .expect("registry compiles");
        let response = router
            .handle(
                request(
                    "tools/call",
                    json!({
                        "name": "query.advanced",
                        "arguments": {
                            "repository": selector(),
                            "query": {"op": "execute", "command": "ignored"}
                        }
                    }),
                ),
                cancellation(),
            )
            .await;
        let result = success(response);
        let direct: AnyErrorResponse = serde_json::from_value(result["structuredContent"].clone())
            .expect("forbidden operator uses the checked error contract");
        assert_eq!(
            direct.error,
            public_error(MappedDomainFailure::operator_forbidden("query"))
                .expect("authoritative operator mapping builds")
        );
        assert_eq!(router.executor.calls.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn advanced_cost_limit_has_a_stable_domain_code() {
        let router = ToolRouter::new(FixtureExecutor::default(), ExposureProfile::Developer)
            .expect("registry compiles");
        let response = router
            .handle(
                request(
                    "tools/call",
                    json!({
                        "name": "query.advanced",
                        "arguments": {
                            "repository": selector(),
                            "query": {"op": "scan", "entity": "function"},
                            "cost_limit": 1
                        }
                    }),
                ),
                cancellation(),
            )
            .await;
        let result = success(response);
        assert_eq!(result["structuredContent"]["error"]["code"], "COST_LIMIT");
        assert_eq!(router.executor.calls.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn batch_plan_and_profile_failures_remain_top_level_domain_errors() {
        let developer = ToolRouter::new(FixtureExecutor::default(), ExposureProfile::Developer)
            .expect("registry compiles");
        let invalid_plan = developer
            .handle(
                request(
                    "tools/call",
                    json!({
                        "name": "query.batch",
                        "arguments": {
                            "repository": selector(),
                            "operations": [
                                {
                                    "id": "first",
                                    "tool": "code.locate",
                                    "depends_on": ["second"],
                                    "arguments": {"query": "publish"}
                                },
                                {
                                    "id": "second",
                                    "tool": "code.locate",
                                    "depends_on": ["first"],
                                    "arguments": {"query": "stage"}
                                }
                            ]
                        }
                    }),
                ),
                cancellation(),
            )
            .await;
        let invalid_plan = success(invalid_plan);
        let invalid_plan: AnyErrorResponse =
            serde_json::from_value(invalid_plan["structuredContent"].clone())
                .expect("batch plan failure uses the checked error contract");
        assert_eq!(
            invalid_plan.error,
            public_error(MappedDomainFailure::invalid_argument("operations"))
                .expect("authoritative batch plan mapping builds")
        );

        let scout = ToolRouter::new(FixtureExecutor::default(), ExposureProfile::Scout)
            .expect("registry compiles");
        let hidden = scout
            .handle(
                request(
                    "tools/call",
                    json!({
                        "name": "query.batch",
                        "arguments": {
                            "repository": selector(),
                            "operations": [
                                {
                                    "id": "relations",
                                    "tool": "symbol.relationships",
                                    "arguments": {}
                                }
                            ]
                        }
                    }),
                ),
                cancellation(),
            )
            .await;
        let hidden = success(hidden);
        let hidden: AnyErrorResponse = serde_json::from_value(hidden["structuredContent"].clone())
            .expect("batch profile failure uses the checked error contract");
        assert_eq!(
            hidden.error,
            public_error(MappedDomainFailure::unsupported_capability("operations"))
                .expect("authoritative profile mapping builds")
        );
        assert_eq!(developer.executor.calls.load(Ordering::Relaxed), 0);
        assert_eq!(scout.executor.calls.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn versioned_error_goldens_are_checked_source_free_envelopes() {
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../tests/fixtures/errors/mcp-error-goldens-1.0.json"
        ))
        .expect("checked error goldens are valid JSON");
        let observed: Vec<ErrorCode> = fixture["envelopes"]
            .as_array()
            .expect("golden envelopes are an array")
            .iter()
            .map(|envelope| {
                serde_json::from_value::<AnyErrorResponse>(envelope.clone())
                    .expect("golden envelope satisfies the checked Rust contract")
                    .error
                    .code()
            })
            .collect();
        assert_eq!(
            observed,
            [
                ErrorCode::InvalidCursor,
                ErrorCode::TypeMismatch,
                ErrorCode::BudgetExceeded,
                ErrorCode::CostLimit,
                ErrorCode::OperatorForbidden,
                ErrorCode::BindingInvalid,
                ErrorCode::BindingTypeMismatch,
            ]
        );

        let additive: AnyErrorResponse = serde_json::from_str(include_str!(
            "../../../tests/fixtures/errors/mcp-error-envelope-1.0-additive-details.json"
        ))
        .expect("additive detail fixture remains compatible");
        assert_eq!(additive.error.code(), ErrorCode::InvalidCursor);
        assert_eq!(additive.error.details().len(), 2);

        let encoded = serde_json::to_string(&fixture).expect("goldens serialize");
        for forbidden in ["C:\\", "/home/", "BEGIN PRIVATE KEY", "gho_"] {
            assert!(!encoded.contains(forbidden));
        }
    }

    fn pack_input(seeds: ContextSeedSelector) -> ContextPackInput {
        ContextPackInput {
            repository: selector(),
            generation: None,
            task: "fix duplicate payment creation".to_owned(),
            seeds,
            token_budget: 4500,
            source_policy: None,
            sections: None,
            diversity: None,
            min_confidence: None,
            response_profile: None,
            continuation: None,
            explain: None,
        }
    }

    #[test]
    fn context_pack_requires_at_least_one_seed() {
        let empty = ContextSeedSelector {
            symbols: None,
            paths: None,
            routes: None,
            tests: None,
            located: None,
            change: None,
            plan: None,
        };
        assert!(!context_pack_invariants_are_valid(&pack_input(empty)));

        let symbol = ContextSeedSelector {
            symbols: Some(vec![
                "sym1_cecigxytq5fdpxizkjlxeqzrbmtnd2odobb4eey"
                    .parse()
                    .expect("valid symbol id"),
            ]),
            paths: None,
            routes: None,
            tests: None,
            located: None,
            change: None,
            plan: None,
        };
        assert!(context_pack_invariants_are_valid(&pack_input(symbol)));
    }

    #[test]
    fn context_pack_profiles_and_source_controls_are_publicly_reachable() {
        for response_profile in ["compact", "standard", "evidence"] {
            validate_capability_input(
                VerticalTool::ContextPack,
                &json!({
                    "response_profile": response_profile,
                    "source_policy": "evidence_heavy",
                    "sections": ["definitions", "architecture"],
                    "diversity": "architecture",
                    "min_confidence": 700
                }),
                CapabilityBindingPolicy::Materialized,
            )
            .expect("advertised context controls pass capability preflight");
        }
    }
    fn aggregate_recovery_fixture() -> Map<String, Value> {
        let mut output = retained_output("source.read");
        output["coverage"]["status"] = json!(rootlight_ir::CoverageStatus::Unknown);
        for language in output["coverage"]["languages"].as_array_mut().unwrap() {
            language["tier"] = json!(rootlight_mcp_contract::vertical::AnalysisTier::D);
            language["status"] = json!(rootlight_ir::CoverageStatus::Unknown);
        }
        let file = output["data"]["chunks"][0]["source_ref"]["span"]["file"].clone();
        output["data"]["source_recovery"] = json!({
            "cause": rootlight_ir::AggregateSourceRecovery {
                source_inventory: rootlight_ids::ContentHash::from_bytes([9; 32]),
                members: 10, derived_members: 1,
                stage: rootlight_ir::AggregateCapacityStage::StructuralAppend,
                resource: rootlight_ir::AggregateCapacityResource::Entities,
                observed: 11, limit: 10, text_snapshot_bytes: 8192,
            },
            "files": [{"file": file, "text_search": "whole_source_projection"}],
        });
        output
    }

    #[tokio::test]
    async fn aggregate_source_recovery_requires_current_contract_without_losing_bytes() {
        let output = aggregate_recovery_fixture();
        let source_content = output["data"]["chunks"][0]["content"].clone();
        let router = ToolRouter::new(
            StaticExecutor { result: Ok(output) },
            ExposureProfile::Developer,
        )
        .unwrap();
        for version in ["1.4", "1.3", "1.2", "1.1", "1.0"] {
            let mut input = retained_input("source.read");
            input["encoding"] = json!("utf8_lossless_when_valid");
            let result = success(
                router
                    .handle(
                        request(
                            "tools/call",
                            json!({
                                "name": "source.read", "arguments": input,
                                "_meta": {(TOOL_CONTRACT_VERSION_META_KEY): version},
                            }),
                        ),
                        cancellation(),
                    )
                    .await,
            );
            assert_eq!(result["structuredContent"]["schema_version"], version);
            if version == "1.4" {
                assert_eq!(result["isError"], false);
                assert_eq!(
                    result["structuredContent"]["data"]["chunks"][0]["content"],
                    source_content
                );
                let checked: SourceReadOutputV1_4 =
                    serde_json::from_value(result["structuredContent"].clone()).unwrap();
                let EntityToolResponse::Success(checked) = checked else {
                    panic!("source success");
                };
                assert!(checked.data.source_recovery.is_some());
            } else {
                assert_eq!(result["isError"], true);
                let error: AnyErrorResponse =
                    serde_json::from_value(result["structuredContent"].clone()).unwrap();
                assert_eq!(error.error.code(), ErrorCode::ProtocolMismatch);
                assert_eq!(
                    error.error.next_actions(),
                    &[NextAction::SelectSupportedVersion]
                );
                assert_eq!(
                    error
                        .error
                        .details()
                        .get(&DetailKey::parse("supported_version").unwrap()),
                    Some(&PublicValue::Label(SafeLabel::parse("1.4").unwrap()))
                );
                assert!(result["structuredContent"].get("data").is_none());
            }
        }
    }

    #[tokio::test]
    async fn aggregate_source_recovery_cost_is_charged_before_publication() {
        let router = ToolRouter::new(
            StaticExecutor {
                result: Ok(aggregate_recovery_fixture()),
            },
            ExposureProfile::Developer,
        )
        .unwrap();
        let mut input = retained_input("source.read");
        input["encoding"] = json!("utf8_lossless_when_valid");
        let result = success(
            router
                .handle(
                    request(
                        "tools/call",
                        json!({"name": "source.read", "arguments": input.clone()}),
                    ),
                    cancellation(),
                )
                .await,
        );
        assert_eq!(result["isError"], false);
        let mut independent = result["structuredContent"].clone();
        independently_recount_usage(&mut independent);
        assert_eq!(result["structuredContent"]["usage"], independent["usage"]);
        let tokens = result["structuredContent"]["usage"]["estimated_tokens"]
            .as_u64()
            .unwrap();
        assert!(tokens > 1 && tokens <= u64::from(u16::MAX));
        input.insert("budget".into(), json!({"max_tokens": tokens - 1}));
        let rejected = success(
            router
                .handle(
                    request(
                        "tools/call",
                        json!({"name": "source.read", "arguments": input}),
                    ),
                    cancellation(),
                )
                .await,
        );
        assert_eq!(rejected["isError"], true);
        assert_eq!(
            rejected["structuredContent"]["error"]["code"],
            "RESOURCE_EXHAUSTED"
        );
        assert!(rejected["structuredContent"].get("data").is_none());
    }

    #[tokio::test]
    async fn malformed_recovery_is_not_attributed_to_an_old_contract() {
        let mut output = aggregate_recovery_fixture();
        output["data"]["source_recovery"]["files"] = json!([]);
        let router = ToolRouter::new(
            StaticExecutor { result: Ok(output) },
            ExposureProfile::Developer,
        )
        .unwrap();
        let mut input = retained_input("source.read");
        input["encoding"] = json!("utf8_lossless_when_valid");
        let response = router
            .handle(
                request(
                    "tools/call",
                    json!({
                        "name": "source.read", "arguments": input,
                        "_meta": {(TOOL_CONTRACT_VERSION_META_KEY): "1.3"},
                    }),
                ),
                cancellation(),
            )
            .await;
        assert!(matches!(response, HandlerResponse::Error { .. }));
    }
}
