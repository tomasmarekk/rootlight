//! Native grammars behind the parser-independent SDK.
//!
//! The public surface exposes checked Rootlight metadata only. Native parser
//! values remain private to this crate so grammar upgrades cannot leak into IR.

#![forbid(unsafe_code)]

mod bash_module_references;
mod config;
mod ecmascript_identifier_effects;
mod ecmascript_value_loads;
mod fsharp_bindings;
mod groovy_bindings;
mod groovy_callables;
mod groovy_calls;
mod groovy_members;
mod handlebars_bindings;
mod haskell_bindings;
mod html_closing_tags;
mod incremental;
mod json_schema_pointer;
mod liquid_bindings;
mod lowering;
mod lua_bindings;
mod markdown_bindings;
mod nix_attributes;
mod nix_bindings;
mod perl_bindings;
mod perl_code_values;
mod pool;
mod python_module_functions;
mod query_pack;
mod registry;
mod runtime;
mod source_view;
mod turtle_terms;
mod vba_bindings;
mod vba_pointer;

pub use config::{ParserSettings, RuntimeConfig, RuntimeConfigError};
pub use incremental::{
    ParseReuseKey, ParseWithPrevious, PreviousParse, ReuseInvalidation, ReuseStatus, SourceEdit,
    SourceEditError, SourceEditIdentity,
};
pub use lowering::{
    TreeSitterAnalyzer, TreeSitterAnalyzerConfigError, TreeSitterStructuralArtifact,
    TypeScriptAccessorParameter, TypeScriptAssignedCallable, TypeScriptBooleanFactoryReturn,
    TypeScriptCapturedCallbackAssignment, TypeScriptComputedIteration,
    TypeScriptComputedRegistration, TypeScriptDefaultValue, TypeScriptExplicitNameRoutes,
    TypeScriptExplicitNameSelection, TypeScriptForwardedArgument, TypeScriptGlobalInstallation,
    TypeScriptIndexedProperty, TypeScriptMemberCallableValue, TypeScriptModuleRoute,
    TypeScriptModuleRoutes, TypeScriptNamedReexport, TypeScriptNestedMemberWrite,
    TypeScriptOptionMember, TypeScriptQueuedCall, TypeScriptReturnedCallableMember,
    TypeScriptReturnedPropertyRegistration, TypeScriptSubclassOptionFactory,
    TypeScriptSuppliedCallbackValue, TypeScriptValueImport, TypeScriptValueSyntax,
    TypeScriptVitestSetup,
};
pub use registry::{GrammarDescriptor, GrammarFamily, GrammarRegistry, RegistryError};
pub use rootlight_adapter_sdk::{
    StructuralClassificationGap, structural_captured_name, structural_entity_classification_gap,
    structural_entity_kind, structural_entity_kind_from_source, structural_syntax_fact_order,
};
pub use rootlight_encoding::xml::DeclarationError as XmlDeclarationError;
pub use runtime::{
    CacheStats, FSharpAdmissionKind, FSharpAdmissionWitness, NativeClassicScriptName,
    NativeClassicScriptNameKind, NativeClassicScriptNames, NativeCommonJsPath,
    NativeIdentityRefusal, NativeIdentityRefusalDetails, NativeIdentityWorkLimit,
    NativeScannerRefusal, NativeScannerRefusalDetails, NativeVueAliasReference, NativeVueAliasUse,
    NativeVueKeyedLoop, NativeVueLoopBindings, NativeVueMarkupAttribute, NativeVueMarkupElement,
    NativeVueTemplateBindings, NativeVueTemplateStructure, NativeXmlEncodingRefusal, RuntimeStats,
    TreeSitterProvider,
};

/// Exact adapter crate version compiled into this runtime.
pub const ADAPTER_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Exact pinned Tree-sitter runtime crate version.
///
/// The workspace dependency is exact-pinned; keeping this adjacent to the
/// adapter API makes evidence producers record the runtime they actually use.
pub const TREE_SITTER_RUNTIME_VERSION: &str = "0.26.11";
