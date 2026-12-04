//! Bounded synchronous contracts for Rootlight parser and language adapters.
//!
//! Adapters receive either one immutable generation-bound source or one
//! canonical project input set and can publish only through transactional
//! sinks with explicit cumulative budgets.

#![forbid(unsafe_code)]

mod dart_names;
mod descriptor;
mod ecmascript_string_literal;
mod erlang_names;
mod error;
mod groovy_names;
mod ir_accounting;
mod json_names;
mod limits;
mod lua_names;
mod nix_names;
mod objective_c_names;
mod powershell_names;
mod prolog_names;
pub mod pwct;
mod python_expression_scopes;
mod python_scope_directives;
mod r_names;
mod report;
mod request;
mod rust_bindings;
mod rust_inherent_owners;
mod sink;
mod sql_names;
mod structural;
mod structural_identity;
pub mod testkit;
mod toml_names;
mod typescript_bindings;
mod typescript_computed_methods;
mod typescript_identity;
mod typescript_local_keys;
mod typescript_signature_parameters;
mod yaml_names;

/// Validated Unicode views over caller-owned bytes without filesystem access.
pub use rootlight_vfs::{SourceText, TextEncoding};

pub use dart_names::canonical_dart_constructor_signature;
pub use descriptor::{
    EncodingId, LanguageId, MemoryAdmissionPolicy, MemoryAdmissionStatus, MemoryEnforcement,
    ParseCapabilities, ProducerDescriptor,
};
pub use ecmascript_string_literal::{
    decode_ecmascript_string_literal, decode_ecmascript_string_literal_with_owned_limit,
    typescript_ambient_external_module_name, typescript_module_augmentation_name,
};
pub use erlang_names::{
    atom_end as erlang_atom_end, canonical_function_head as canonical_erlang_function_head,
    canonical_qualified_function_call as canonical_erlang_qualified_function_call,
    function_head as erlang_function_head,
};
pub use error::{
    AdapterError, DescriptorError, LabelError, LabelField, LabelViolation, LimitError, ReportError,
    RequestError, ResourceKind, SinkError, SnapshotError,
};
pub use limits::{
    AnalysisLimits, BatchThresholds, ProjectAnalysisLimits, RemainingBudget, StreamLimits,
    StreamUsage,
};
pub use nix_names::{nix_canonical_attribute_name, nix_static_attribute_name};
pub use objective_c_names::canonical_objective_c_selector;
pub use prolog_names::{
    canonical_nonterminal_head, canonical_predicate_head, character_code_literal_len,
    predicate_head,
};
pub use python_expression_scopes::{
    PythonExpressionScope, PythonExpressionScopes, is_python_anonymous_scope,
    python_expression_scopes, python_expression_scopes_with_calls,
};
pub use python_scope_directives::{
    PYTHON_MODULE_MEMBER_CALL, PythonScopeTargets, is_python_scope_directive,
    is_python_scope_target_marker, python_captured_binding_role, python_captured_callable_role,
    python_captured_formal_role, python_doctest_binding_role, python_doctest_formal_role,
    python_generic_origin_receiver, python_import_annotation_role, python_is_generic_origin_call,
    python_is_returned_function_call, python_module_callable_role, python_receiver_field_role,
    python_scope_binding_role, python_scope_binding_targets, python_scope_directive_role,
    python_scope_directive_targets, python_type_parameter_use_role,
};
pub use report::{
    AnalysisReport, CoverageReport, DomainCoverage, ParseReport, ProjectAnalysisReport,
    ResourceUsage, StreamEnd, WorkReport,
};
pub use request::{
    AnalysisRequest, AnalysisUnitId, BuildTargetId, GeneratedOriginMapping,
    GenerationBoundSnapshot, IncludedRange, NativeVbaModuleKind, ParseRequest,
    ProjectAnalysisRequest, ProjectSourceInput, TransformationId,
};
pub use rootlight_ecmascript::canonical_ecmascript_identifier;
pub use rust_bindings::{
    RustBindingLookup, RustBindings, RustDirectDefinition, canonical_rust_identifier,
};
pub use rust_inherent_owners::{
    RustInherentOwnerPlan, RustInherentOwnerProof, RustStructFieldProof, rust_inherent_owner_plan,
};
pub use sink::{
    AdapterDiagnostic, AnalysisOutput, BoundedIrSink, BoundedSyntaxSink, DiagnosticCode, IrBatch,
    IrBatchSink, IrRecord, IrRemainingBudget, LanguageAnalyzer, ParseOutput, ParseProvider,
    ProjectAnalysisOutput, ProjectLanguageAnalyzer, SyntaxFact, SyntaxFactBatch, SyntaxFactKind,
    SyntaxFactSink, SyntaxKindLabel, execute_analysis, execute_parse, execute_parse_transaction,
    execute_project_analysis,
};
pub use structural::{
    StructuralClassificationGap, structural_captured_name, structural_captured_name_for_fact,
    structural_captured_name_for_language, structural_display_name_for_language,
    structural_entity_classification_gap, structural_entity_kind,
    structural_entity_kind_from_source, structural_preprocessor_context_gaps,
    structural_signature_is_preprocessor_context, structural_syntax_fact_order,
    structural_type_member_kind, vba_module_name,
};
pub use structural_identity::derive_structural_occurrence_identity;
pub use typescript_bindings::{TypeScriptInferBinding, typescript_infer_bindings};
pub use typescript_computed_methods::{
    TypeScriptComputedMethodEvidence, typescript_computed_method_evidence,
    typescript_computed_method_identity,
};
pub use typescript_identity::{
    TYPESCRIPT_PARAMETER_PROPERTY_FIELD_DISCRIMINATOR, TYPESCRIPT_STATIC_CLASS_FIELD_DISCRIMINATOR,
    typescript_function_signature_prefix, typescript_overload_discriminator,
    typescript_static_method_discriminator, typescript_static_method_prefix,
};
pub use typescript_local_keys::{
    TypeScriptLocalComputedKeyEvidence, typescript_local_computed_key_evidence,
};
pub use typescript_signature_parameters::{
    TypeScriptSignatureParameterOwners, is_typescript_signature_parameter_metadata,
};
pub use yaml_names::{
    YamlBlockScalar, YamlCollectionKind, YamlCollectionTag, YamlDocumentContext, YamlScalarIdentity,
};
