//! Explicit version-one compiler capture fields shared with the fixed driver.
//! These are untrusted transport values until correlated with the request; even
//! correlated values do not assert repository build or resolver authority.

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};

mod augmented_reexports;
mod default_function;
mod direct_imported_class;
mod direct_imported_function;
mod explicit_interface_reexports;
mod project_type_references;
mod star_reexports;
pub use augmented_reexports::*;
pub use default_function::*;
pub use direct_imported_class::*;
pub use direct_imported_function::*;
pub use explicit_interface_reexports::*;
pub use project_type_references::*;
pub use star_reexports::*;

pub use rootlight_ir::{
    TypeScriptProgramLookup, TypeScriptProgramLookupEncoding, TypeScriptProgramLookupOperation,
    TypeScriptProgramLookupOrigin, TypeScriptProgramLookupOutcome,
};

/// Immutable sources, explicit profiles, and limits for one compiler capture.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramRequest {
    /// Exact request contract identifier.
    pub schema: String,
    /// Caller-generated opaque correlation identifier.
    pub request_id: String,
    /// Exact admitted compiler version and tool-bundle identity.
    pub compiler: TypeScriptProgramCompiler,
    /// Explicit requested programs; no nearest-config selection is implied.
    pub profiles: Vec<TypeScriptProgramProfile>,
    /// Up to 4096 captured project sources, including config and package metadata.
    pub sources: Vec<TypeScriptProgramSource>,
    /// Up to 512 admitted compiler declaration-library sources.
    pub libraries: Vec<TypeScriptProgramLibrary>,
    /// Explicit package data and lookup witnesses, distinct from project sources.
    #[serde(
        default,
        deserialize_with = "optional_value",
        skip_serializing_if = "Option::is_none"
    )]
    pub package_context: Option<TypeScriptProgramPackageContext>,
    /// Opt-in lossless lookup representation; omission keeps the original literal contract.
    #[serde(
        default,
        deserialize_with = "optional_value",
        skip_serializing_if = "Option::is_none"
    )]
    pub lookup_encoding: Option<TypeScriptProgramLookupEncoding>,
    /// Requested ceilings constrained by the host's fixed limits.
    pub limits: TypeScriptProgramLimits,
}

/// Compiler identity copied verbatim into a successful response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramCompiler {
    /// Exact admitted compiler release.
    pub version: String,
    /// Lowercase hexadecimal fingerprint of the authenticated complete tool bundle.
    pub bundle_digest: String,
}

/// One explicit config and data-only option override set.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramProfile {
    /// Unique caller-selected program identifier.
    pub id: String,
    /// Canonical project-relative path to a captured JSON configuration.
    pub config_path: String,
    /// Data consumed by the compiler API; never executed as configuration code.
    pub options_overrides: Map<String, Value>,
}

/// One captured project file; identity hashes refer to physical source bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramSource {
    /// Canonical project-relative path.
    pub path: String,
    /// Decoded UTF-8 text supplied to the compiler, bounded to one MiB per file.
    pub text: String,
    /// Opaque stable file identity supplied by the source owner.
    pub file_id: String,
    /// Opaque content identity of the captured physical source.
    pub content_hash: String,
}

/// One admitted declaration file under the virtual compiler library root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramLibrary {
    /// Canonical tool-relative path beginning with `lib/`.
    pub path: String,
    /// Decoded UTF-8 declaration source, bounded to one MiB per file.
    pub text: String,
    /// Opaque identity of the admitted declaration source.
    pub content_hash: String,
}

/// Independent limits for compiler observations and serialized output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramLimits {
    /// Maximum logical host observations: 100000 literal or 131072 interned.
    pub max_lookups: usize,
    /// Maximum serialized response size, at most 16 MiB.
    pub max_output_bytes: usize,
    /// Maximum actual source members in any one program, at most 8192.
    pub max_program_files: usize,
    /// Maximum explicit programs in one capture, at most 16.
    pub max_programs: usize,
}

/// Correlated compiler-program observations, without build-context authority.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramResult {
    /// Exact result contract identifier.
    pub schema: String,
    /// Echoed request correlation identifier.
    pub request_id: String,
    /// Actual compiler version reported by the fixed driver.
    pub compiler_version: String,
    /// Echoed authenticated tool-bundle fingerprint.
    pub bundle_digest: String,
    /// Exactly one result for each explicit requested profile.
    pub programs: Vec<TypeScriptCapturedProgram>,
    /// Ordered logical observations, expanded after validation of an interned response.
    pub lookups: Vec<TypeScriptProgramLookup>,
    /// Exact admitted context inventory and seal, absent for legacy requests.
    #[serde(
        default,
        deserialize_with = "optional_value",
        skip_serializing_if = "Option::is_none"
    )]
    pub package_context: Option<TypeScriptProgramPackageContextInventory>,
    /// Exact scope label `compiler_program_only`.
    pub scope: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct InternedTypeScriptProgramResult {
    pub(super) schema: String,
    pub(super) request_id: String,
    pub(super) compiler_version: String,
    pub(super) bundle_digest: String,
    pub(super) programs: Vec<TypeScriptCapturedProgram>,
    pub(super) lookup_encoding: TypeScriptProgramLookupEncoding,
    #[serde(deserialize_with = "rootlight_ir::deserialize_typescript_program_lookup_array")]
    pub(super) lookup_rows: Vec<rootlight_ir::TypeScriptProgramInternedLookupRow>,
    #[serde(deserialize_with = "rootlight_ir::deserialize_typescript_program_lookup_array")]
    pub(super) lookups: Vec<u32>,
    #[serde(default, deserialize_with = "optional_value")]
    pub(super) package_context: Option<TypeScriptProgramPackageContextInventory>,
    pub(super) scope: String,
}

/// Observations for one explicitly requested compiler program.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptCapturedProgram {
    /// Echoed requested profile identifier.
    pub id: String,
    /// Echoed project-relative configuration path.
    pub config_path: String,
    /// Compiler-reported effective options, including internal enum values.
    pub effective_options: Map<String, Value>,
    /// Virtual absolute selected roots, including diagnosed missing explicit roots.
    pub root_files: Vec<String>,
    /// Actual admitted members, retaining their source roles and identities.
    pub source_files: Vec<TypeScriptProgramMember>,
    /// Source-backed static module import observations.
    pub imports: Vec<TypeScriptProgramImport>,
    /// Exact named-import unique-symbol key observations; absent in older captures.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub imported_keys: Option<Vec<TypeScriptProgramImportedKey>>,
    /// Source-backed JSX name observations, absent when an older driver did not collect them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jsx_bindings: Option<Vec<TypeScriptProgramJsxBinding>>,
    /// Ambient compiler-library Symbol member observations, absent from older captures.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub library_keys: Option<Vec<TypeScriptProgramLibraryKey>>,
    /// Same-file inferred unique-symbol const keys, absent from older captures.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_keys: Option<Vec<TypeScriptProgramLocalKey>>,
    /// Positive property declarations selected by this Program; absence grants no property authority.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub property_bindings: Option<Vec<TypeScriptProgramPropertyBinding>>,
    /// Written member declarations selected for a Reference by this Program.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_bindings: Option<Vec<TypeScriptProgramPropertyBinding>>,
    /// Complete configured declarations selected for authored cross-file type roles.
    #[serde(
        default,
        deserialize_with = "optional_value",
        skip_serializing_if = "Option::is_none"
    )]
    pub project_type_references: Option<TypeScriptProgramProjectTypeReferences>,
    /// Written bare calls with a unanimous project ambient value declaration.
    #[serde(
        default,
        deserialize_with = "optional_value",
        skip_serializing_if = "Option::is_none"
    )]
    pub project_ambient_call_references: Option<TypeScriptProgramProjectTypeReferences>,
    /// Selected overload signatures with one same-file function implementation.
    #[serde(
        default,
        deserialize_with = "optional_value",
        skip_serializing_if = "Option::is_none"
    )]
    pub project_local_overload_calls: Option<TypeScriptProgramProjectTypeReferences>,
    /// Evaluated receivers with a unanimous project ambient value declaration.
    #[serde(
        default,
        deserialize_with = "optional_value",
        skip_serializing_if = "Option::is_none"
    )]
    pub project_ambient_receiver_reads: Option<TypeScriptProgramProjectTypeReferences>,
    /// Checker-observed UMD qualified type names, absent from older or bounded captures.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub umd_type_bindings: Option<Vec<TypeScriptProgramUmdTypeBinding>>,
    /// Direct declaration-file export operands with a compiler-selected Class value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub export_equals_bindings: Option<Vec<TypeScriptProgramExportEqualsBinding>>,
    /// Direct named type imports backed by a same-Program export assignment.
    #[serde(
        default,
        deserialize_with = "optional_value",
        skip_serializing_if = "Option::is_none"
    )]
    pub export_equals_named_type_bindings:
        Option<Vec<TypeScriptProgramExportEqualsNamedTypeBinding>>,
    /// Direct constructions with an authored UMD Export alias as their lexical callee.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub umd_constructor_alias_bindings: Option<Vec<TypeScriptProgramUmdConstructorAliasBinding>>,
    /// Direct call identifiers selected from authenticated package declaration members.
    /// Omission and an empty list carry no package-global binding authority.
    #[serde(
        default,
        deserialize_with = "optional_value",
        skip_serializing_if = "Option::is_none"
    )]
    pub package_global_calls: Option<Vec<TypeScriptProgramPackageGlobalCall>>,
    /// Checker-observed Vue template geometry, absent from older captures.
    #[serde(
        default,
        deserialize_with = "optional_value",
        skip_serializing_if = "Option::is_none"
    )]
    pub vue_template_witnesses: Option<Vec<TypeScriptProgramVueTemplateWitness>>,
    /// All compiler diagnostics within the packet bound; these do not establish proof.
    pub diagnostics: Vec<TypeScriptProgramDiagnostic>,
    /// Inclusive first index into the result's ordered lookup array.
    pub lookup_start: usize,
    /// Exclusive last index into the result's ordered lookup array.
    pub lookup_end: usize,
    /// Exclusive end of config parsing lookups, absent from older captures.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub configuration_lookup_end: Option<usize>,
    /// Config parsing diagnostics, separated from later program diagnostics.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub configuration_diagnostics: Option<Vec<TypeScriptProgramDiagnostic>>,
    /// Complete checker declaration sets for supported written local import aliases.
    #[serde(
        default,
        deserialize_with = "optional_value",
        skip_serializing_if = "Option::is_none"
    )]
    pub aliased_import_bindings: Option<Vec<TypeScriptProgramAliasedImportBinding>>,
    /// Direct named imports with a checker-selected physical and augmented declaration set.
    /// Omission and an empty section carry no augmentation authority.
    #[serde(
        default,
        deserialize_with = "optional_value",
        skip_serializing_if = "Option::is_none"
    )]
    pub unaliased_augmented_import_bindings: Option<Vec<TypeScriptProgramAliasedImportBinding>>,
    /// Positive written Class construction witnesses for direct relative runtime imports.
    /// Older captures and omitted or empty sections grant no construction authority.
    #[serde(
        default,
        deserialize_with = "optional_value",
        skip_serializing_if = "Option::is_none"
    )]
    pub direct_imported_class_constructions:
        Option<Vec<TypeScriptProgramDirectImportedClassConstruction>>,
    /// Positive function construction witnesses, absent from older captures.
    #[serde(
        default,
        deserialize_with = "optional_value",
        skip_serializing_if = "Option::is_none"
    )]
    pub default_function_constructions: Option<TypeScriptProgramDefaultFunctionConstructions>,
    /// Positive direct Function calls, absent from older captures.
    #[serde(
        default,
        deserialize_with = "optional_value",
        skip_serializing_if = "Option::is_none"
    )]
    pub direct_imported_function_calls: Option<Vec<TypeScriptProgramDirectImportedFunctionCall>>,
    /// Positive configured observations for an explicit named re-export to an authored Interface.
    #[serde(
        default,
        deserialize_with = "optional_value",
        skip_serializing_if = "Option::is_none"
    )]
    pub explicit_named_interface_reexports:
        Option<Vec<TypeScriptProgramExplicitNamedInterfaceReexport>>,
    /// Ambient Function declarations selected through a complete set of ordinary star routes.
    #[serde(
        default,
        deserialize_with = "optional_value",
        skip_serializing_if = "Option::is_none"
    )]
    pub star_function_reexports: Option<Vec<TypeScriptProgramStarFunctionReexport>>,
    /// Merged Interfaces reached by an ordinary explicit re-export of the same name.
    #[serde(
        default,
        deserialize_with = "optional_value",
        skip_serializing_if = "Option::is_none"
    )]
    pub explicit_augmented_interface_reexports: Option<Vec<TypeScriptProgramAugmentedReexport>>,
}

/// Source role under an explicit virtual root.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TypeScriptProgramOrigin {
    /// Captured repository input.
    Project,
    /// Admitted compiler declaration library.
    CompilerLibrary,
    /// Separately captured inert package metadata or declarations; never a project file.
    PackageContext,
}

/// A compiler member correlated with one immutable input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramMember {
    /// Virtual absolute path under the project, compiler library or package scope.
    pub path: String,
    /// Source role matching the virtual path and request inventory.
    pub origin: TypeScriptProgramOrigin,
    /// Exact project file identity, absent for compiler libraries and package context.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_id: Option<String>,
    /// Exact input physical-source identity.
    pub content_hash: String,
    /// Checked decoded-text seal for package context only; no project identity claim.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

/// One static import/export module literal observed in an actual program member.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramImport {
    /// Virtual absolute path to the captured project importer.
    pub importer: String,
    /// Inclusive UTF-8 byte offset of the written statement in request text.
    pub statement_start: usize,
    /// Exclusive UTF-8 byte offset of the written statement.
    pub statement_end: usize,
    /// Inclusive UTF-8 byte offset of the quoted module literal.
    pub literal_start: usize,
    /// Exclusive UTF-8 byte offset of the quoted module literal.
    pub literal_end: usize,
    /// Strictly decoded string value without package or runtime interpretation.
    pub literal: String,
    /// Selected virtual absolute member path, when module resolution found one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// Compiler-collected literal with consistent resolution traces, not a proof flag.
    /// Ordinary shadowable `require()` observations are explicitly false.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compiler_import: Option<bool>,
    /// Compiler-collected ESM import without an import clause; no named binding claim.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub side_effect_only: Option<bool>,
    /// Actual program files containing compiler-symbol declarations for the literal.
    pub symbol_declaration_files: Vec<String>,
    /// Inclusive first lookup observation for this explicit resolution request.
    pub lookup_start: usize,
    /// Exclusive last lookup observation for this explicit resolution request.
    pub lookup_end: usize,
}

/// Nonempty UTF-8 byte interval in one captured source's decoded request text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramRange {
    /// Inclusive first byte on a Unicode scalar boundary.
    pub start: usize,
    /// Exclusive last byte on a Unicode scalar boundary.
    pub end: usize,
}

/// One checker-observed relative named binding and its selected declarations.
/// Native authority and agreement among applicable Programs are checked later.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramAliasedImportBinding {
    /// Virtual absolute path of the importing project member.
    pub importer: String,
    /// Full authored import statement.
    pub statement: TypeScriptProgramRange,
    /// Quoted module literal in the same statement.
    pub module_literal: TypeScriptProgramRange,
    /// Full written specifier including any type modifier and alias.
    pub specifier: TypeScriptProgramRange,
    /// Written imported identifier, before `as` for an alias.
    pub imported: TypeScriptProgramRange,
    /// Written local identifier, coincident with `imported` for a same-token binding.
    pub local: TypeScriptProgramRange,
    /// Exact unescaped spelling of the imported name.
    pub imported_name: String,
    /// Exact unescaped spelling of the local alias.
    pub local_name: String,
    /// Decoded relative module specifier.
    pub module: String,
    /// Exact selected physical project module from the same import trace.
    pub physical_module: String,
    /// Whether the clause or the specifier has a written type modifier.
    pub type_only: bool,
    /// Complete, sorted declarations reported for the checker-selected symbol.
    pub declarations: Vec<TypeScriptProgramAliasedImportDeclaration>,
}

/// A supported native declaration shape selected for a named import alias.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TypeScriptProgramAliasedImportDeclarationKind {
    /// Interface declaration.
    Interface,
    /// Variable declarator.
    Variable,
    /// Function or overload declaration.
    Function,
    /// Class declaration.
    Class,
    /// Type alias declaration.
    TypeAlias,
    /// Enum declaration.
    Enum,
}

/// Exact authored project witness for a member of the selected declaration set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramAliasedImportDeclaration {
    /// Virtual absolute path of the declaring project member.
    pub path: String,
    /// Checker-observed declaration kind.
    pub kind: TypeScriptProgramAliasedImportDeclarationKind,
    /// Full declaration or variable declarator range.
    pub declaration: TypeScriptProgramRange,
    /// Written declaration identifier.
    pub name: TypeScriptProgramRange,
}

/// Compiler-observed direct identifier call to a package global declaration.
///
/// This capture correlates the written caller and its lexical declaration.
/// It does not describe runtime dispatch or project declaration identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramPackageGlobalCall {
    /// Virtual absolute project member containing the call.
    pub source: String,
    /// Whole written call expression in decoded UTF-8.
    pub call: TypeScriptProgramRange,
    /// Exact written, unescaped identifier callee.
    pub callee: TypeScriptProgramRange,
    /// Written spelling shared by the callee and declaration name.
    pub name: String,
    /// The exact package declaration selected by the checker.
    pub target: TypeScriptProgramPackageGlobalCallTarget,
}

/// The typed package global variable declarator and its name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramPackageGlobalCallTarget {
    /// Virtual absolute admitted package declaration member.
    pub path: String,
    /// Whole compiler variable declarator, including its written type.
    pub declaration: TypeScriptProgramRange,
    /// The declarator's own identifier in decoded UTF-8.
    pub name: TypeScriptProgramRange,
}

/// Checker-observed named import used as a computed type property's unique key.
///
/// The fixed driver restricts this observation to one directly exported ambient
/// constant. Consumers must still authenticate native witnesses and every selected
/// program before granting any cross-file binding authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramImportedKey {
    /// Actual project member containing the computed property and named import.
    pub importer: String,
    /// Complete written property signature.
    pub property: TypeScriptProgramRange,
    /// Complete computed property name, including brackets.
    pub bracketed_name: TypeScriptProgramRange,
    /// Single identifier strictly inside the brackets.
    pub key_use: TypeScriptProgramRange,
    /// Complete named import statement selecting the physical target module.
    pub import_statement: TypeScriptProgramRange,
    /// Complete import specifier, including a type modifier or alias if authored.
    pub import_specifier: TypeScriptProgramRange,
    /// Identifier that binds the name in the importing module.
    pub import_local_name: TypeScriptProgramRange,
    /// Authored exported identifier in that same specifier.
    pub imported_name_span: TypeScriptProgramRange,
    /// Decoded local identifier, also used by the computed property.
    pub local_name: String,
    /// Decoded name directly exported by the selected target module.
    pub imported_name: String,
    /// Decoded module string for the existing compiler-owned import site.
    pub module: String,
    /// Exact single direct ambient unique-symbol declaration selected by the checker.
    pub target: TypeScriptProgramUniqueSymbolTarget,
}

/// Directly exported ambient constant with an explicit unique-symbol annotation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramUniqueSymbolTarget {
    /// Actual captured project member containing the declaration.
    pub path: String,
    /// Complete variable declarator, excluding export/declare/const wrappers.
    pub declaration: TypeScriptProgramRange,
    /// Declaration's own identifier.
    pub name: TypeScriptProgramRange,
    /// Exact unique-symbol type annotation, excluding its colon.
    pub annotation: TypeScriptProgramRange,
}

/// Checker-observed ambient Symbol member used as a written object property key.
///
/// Both declarations belong to authenticated compiler libraries in this program.
/// This captures static declaration identity, not a runtime Symbol value or a
/// selected-program semantic certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramLibraryKey {
    /// Virtual project member containing the computed object property.
    pub source: String,
    /// Complete written PropertyAssignment, excluding its optional separator.
    pub property: TypeScriptProgramRange,
    /// Complete bracketed computed NAME, properly contained in the property.
    pub bracketed_name: TypeScriptProgramRange,
    /// Exact unescaped `Symbol` receiver inside the bracketed NAME.
    pub receiver: TypeScriptProgramRange,
    /// Exact unescaped ASCII property identifier after the receiver's dot.
    pub member: TypeScriptProgramRange,
    /// Exact written member spelling, shared by the selected library property.
    pub name: String,
    /// Ambient `Symbol: SymbolConstructor` variable selected for the receiver.
    pub receiver_target: TypeScriptProgramLibraryKeyTarget,
    /// Readonly unique-symbol property declared by library SymbolConstructor.
    pub target: TypeScriptProgramLibraryKeyTarget,
}

/// Declaration source witnesses from an admitted compiler-library member.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramLibraryKeyTarget {
    /// Virtual compiler-library member containing this declaration.
    pub path: String,
    /// Complete variable declarator or property signature, without wrappers or separator.
    pub declaration: TypeScriptProgramRange,
    /// Declaration's own identifier, properly contained in its FULL range.
    pub name: TypeScriptProgramRange,
    /// Explicit type annotation without its colon.
    pub annotation: TypeScriptProgramRange,
}

/// Checker-selected local const initialized by the actual ambient Symbol function.
///
/// All project ranges refer to one captured source's decoded UTF-8 text. This
/// records declared unique-symbol identity and source binding, not a runtime
/// Symbol value or proof that a particular execution reaches its initializer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramLocalKey {
    /// Actual project member containing the property and local const.
    pub source: String,
    /// Complete computed object PropertyAssignment, without its separator.
    pub property: TypeScriptProgramRange,
    /// Complete bracketed computed property NAME.
    pub bracketed_name: TypeScriptProgramRange,
    /// Bare identifier strictly inside the brackets.
    pub key_use: TypeScriptProgramRange,
    /// Exact unescaped spelling shared by the use and declaration NAME.
    pub name: String,
    /// Whole simple const variable declarator, excluding its const wrapper.
    pub declaration: TypeScriptProgramRange,
    /// Const declarator's own identifier NAME.
    pub declaration_name: TypeScriptProgramRange,
    /// Direct bare Symbol call that initializes the const.
    pub initializer: TypeScriptProgramRange,
    /// Actual unescaped Symbol callee inside that initializer.
    pub callee: TypeScriptProgramRange,
    /// Authenticated compiler-library declaration and explicit constructor type.
    pub receiver_target: TypeScriptProgramLibraryKeyTarget,
}

/// Compiler-observed JSX spelling category; this does not certify a runtime target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TypeScriptProgramJsxKind {
    /// Nonintrinsic identifier targeting a same-file const component declaration.
    Component,
    /// ASCII-lowercase identifier targeting an admitted project property declaration.
    Intrinsic,
}

/// One JSX opening name correlated with captured program source and declaration bytes.
///
/// The driver observes declaration categories with the compiler API. Wire validation
/// checks source correlation; native and selected-program proof remains a consumer duty.
/// Non-emitting programs may report names with JSX unset or preserved; retained
/// compiler diagnostics still describe unsupported emission or other program errors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramJsxBinding {
    /// Virtual absolute project member containing the authored JSX.
    pub source: String,
    /// Complete self-closing or paired element in decoded UTF-8 request text.
    pub element: TypeScriptProgramRange,
    /// Opening identifier NAME, excluding angle brackets and whitespace.
    pub tag: TypeScriptProgramRange,
    /// Compiler-observed component or intrinsic category.
    pub kind: TypeScriptProgramJsxKind,
    /// Exact canonical unescaped identifier written by the opening tag.
    pub name: String,
    /// Actual project declaration selected for this spelling in this program.
    pub target: TypeScriptProgramJsxTarget,
}

/// Source witnesses for a direct component variable or intrinsic property declaration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramJsxTarget {
    /// Virtual absolute captured project member containing the declaration.
    pub path: String,
    /// Complete variable declarator or property signature, without outer wrappers.
    pub declaration: TypeScriptProgramRange,
    /// Own identifier NAME properly contained in that declaration.
    pub name: TypeScriptProgramRange,
}

/// A diagnostic emitted by the compiler API rather than repository code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramDiagnostic {
    /// Compiler numeric diagnostic code.
    pub code: u32,
    /// TypeScript diagnostic category (`warning`, `error`, `suggestion`, or `message`).
    pub category: String,
    /// Bounded flattened compiler text, retained as data only.
    pub message: String,
}

/// Package-data and complete-directory witness contract with body-based file availability.
pub const TYPESCRIPT_PROGRAM_PACKAGE_CONTEXT_SCHEMA: &str =
    "rootlight.typescript_package_context/1";
/// Package-context contract that also attests exact listed-file occupancy.
pub const TYPESCRIPT_PROGRAM_PACKAGE_CONTEXT_OCCUPANCY_SCHEMA: &str =
    "rootlight.typescript_package_context/2";

/// Optional inert package inputs; their source-owner authentication is host-owned.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramPackageContext {
    /// Exact supported package-context contract identifier.
    pub schema: String,
    /// Strict UTF-16 lexical path order, up to 1024 complete inventories.
    pub directories: Vec<TypeScriptProgramPackageDirectory>,
    /// Strict UTF-16 lexical path order, up to 4096 exact absence witnesses.
    pub absent: Vec<TypeScriptProgramPackageAbsence>,
    /// Strict UTF-16 lexical path order, up to 1024 metadata/declaration inputs.
    pub files: Vec<TypeScriptProgramPackageFile>,
    /// Optional /2 identity realpaths for exact listed files, up to 8192 in UTF-16 order.
    /// Each path maps to itself within the selected virtual inventory.
    #[serde(
        default,
        deserialize_with = "optional_value",
        skip_serializing_if = "Option::is_none"
    )]
    pub virtual_realpaths: Option<Vec<String>>,
}

/// One explicitly complete direct-child inventory; field order matches its seal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramPackageDirectory {
    /// Canonical virtual package path, without physical drive or parent access.
    pub path: String,
    /// Must be true; a truncated or unreadable directory cannot prove absence.
    pub complete: bool,
    /// Ordered direct children. In /2, a file listing can attest exact occupancy.
    pub entries: Vec<TypeScriptProgramPackageEntry>,
    /// Lowercase SHA-256 of compact ordered complete/entries JSON, without path.
    pub sha256: String,
}

/// One direct directory child; field order is part of the directory seal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramPackageEntry {
    /// Single canonical child name, ordered by JavaScript UTF-16 comparison.
    pub name: String,
    /// Actual child category; a name alone admits neither bytes nor child inventory.
    pub kind: TypeScriptProgramPackageEntryKind,
}

/// Directory-entry and exact-absence categories, closed to files and directories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TypeScriptProgramPackageEntryKind {
    /// A file name, whose bytes require a separate captured package file.
    File,
    /// A directory name, whose contents require a separate complete witness.
    Directory,
}

/// An exact absence witness; an absent directory also excludes descendants.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramPackageAbsence {
    /// Canonical package path to the absent file or directory.
    pub path: String,
    /// Exact queried kind; a file absence cannot donate directory absence.
    pub kind: TypeScriptProgramPackageEntryKind,
}

/// Closed data-only package file categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TypeScriptProgramPackageFileKind {
    /// Object-valued package.json data; scripts and plugins are never executed.
    Metadata,
    /// A .d.ts, .d.mts or .d.cts source consumed only by the compiler parser.
    Declaration,
}

/// One captured package file, deliberately without project FileId or native witness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramPackageFile {
    /// Exact canonical virtual package path listed in its complete parent.
    pub path: String,
    /// Inert metadata or declaration source category.
    pub kind: TypeScriptProgramPackageFileKind,
    /// Decoded Unicode scalar text, sharing the original per-file/workspace bounds.
    pub text: String,
    /// Opaque source-owner correlation; SHA validation does not authenticate it.
    pub content_hash: String,
    /// Lowercase SHA-256 of the exact decoded UTF-8 bytes supplied to the compiler.
    pub sha256: String,
}

/// Echoed package inventory, with exact ordered fields before the trailing seal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramPackageContextInventory {
    /// Exact supported package-context contract identifier.
    pub schema: String,
    /// Exact request directory inventories, in their original canonical order.
    pub directories: Vec<TypeScriptProgramPackageDirectory>,
    /// Exact request absence witnesses, in their original canonical order.
    pub absent: Vec<TypeScriptProgramPackageAbsence>,
    /// Text-free inventory of every captured package input.
    pub files: Vec<TypeScriptProgramPackageFileInventory>,
    /// Exact optional list of virtual identity realpaths authorized by the request.
    #[serde(
        default,
        deserialize_with = "optional_value",
        skip_serializing_if = "Option::is_none"
    )]
    pub virtual_realpaths: Option<Vec<String>>,
    /// SHA-256 of this compact ordered inventory before adding its sha256 field.
    pub sha256: String,
}

/// Exact file correlation in the echoed inventory, without retaining duplicate text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramPackageFileInventory {
    /// Exact canonical captured path.
    pub path: String,
    /// Exact request file category.
    pub kind: TypeScriptProgramPackageFileKind,
    /// Exact decoded UTF-8 byte count.
    pub bytes: usize,
    /// Exact source-owner correlation string.
    pub content_hash: String,
    /// Exact checked decoded-text seal.
    pub sha256: String,
}

// A supplied null is malformed context, not an omitted legacy field.
fn optional_value<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

/// Bounded driver failure data; messages are not promoted to host diagnostics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramFailure {
    /// Exact failure contract identifier.
    pub schema: String,
    /// Echoed request identity when a request could be decoded.
    pub request_id: String,
    /// Stable driver failure category.
    pub code: TypeScriptProgramFailureCode,
    /// Bounded explanatory text from the fixed driver.
    pub message: String,
}

/// Fixed driver failures, independent of compiler diagnostics within a result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TypeScriptProgramFailureCode {
    /// Malformed request fields or schema.
    InvalidRequest,
    /// Input bytes or source count exceeded the capture envelope.
    InputLimit,
    /// The actual compiler release did not match the admitted identity.
    CompilerIdentity,
    /// The selected compiler options require an unsupported host behavior.
    UnsupportedOptions,
    /// A source or option path violated virtual host rules.
    UnsupportedPath,
    /// Host lookup observations exceeded the request ceiling.
    LookupLimit,
    /// Serialized compiler observations exceeded the request ceiling.
    OutputLimit,
    /// Actual program members exceeded the request ceiling.
    ProgramFileLimit,
    /// Requested program count exceeded the request ceiling.
    ProgramLimit,
    /// The compiler API could not complete the capture.
    CompilerFailure,
    /// A code path attempted to emit compiler output.
    EmitForbidden,
}

/// Closed source declaration category observed for a property access.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TypeScriptProgramPropertyKind {
    /// An explicit project property signature, never an index-signature fallback.
    PropertySignature,
    /// An authored constructor parameter that also declares an instance property.
    ParameterProperty,
    /// A written instance property selected through direct `this` in the same Class.
    PropertyDeclaration,
    /// A written instance Class property selected through a plain Identifier receiver.
    InstancePropertyDeclaration,
    /// An exact written field or method name selected for declaration navigation.
    MemberDeclaration,
    /// A written computed signature whose checker-selected string key names the access.
    ComputedMemberDeclaration,
    /// A property declaration introduced by a plain assignment on a named callable.
    CallableAssignmentDeclaration,
    /// A declaration introduced by a first plain write on a fresh const object.
    ObjectAssignmentDeclaration,
}

impl TypeScriptProgramPropertyKind {
    /// Whether the observation supplies declaration navigation alone.
    #[must_use]
    pub const fn reference_only(self) -> bool {
        matches!(
            self,
            Self::MemberDeclaration
                | Self::ComputedMemberDeclaration
                | Self::CallableAssignmentDeclaration
                | Self::ObjectAssignmentDeclaration
        )
    }

    /// Whether a written assignment provides the property's declaration.
    #[must_use]
    pub const fn assignment_declaration(self) -> bool {
        matches!(
            self,
            Self::CallableAssignmentDeclaration | Self::ObjectAssignmentDeclaration
        )
    }
}

/// One member access and its source-backed declaration in the same actual Program.
///
/// This packet describes a property slot. It grants no runtime assignment or call-target authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramPropertyBinding {
    /// Virtual project member containing the access.
    pub source: String,
    /// Complete decoded UTF-8 property-access range.
    pub access: TypeScriptProgramRange,
    /// Receiver expression properly preceding the member name.
    pub receiver: TypeScriptProgramRange,
    /// Written identifier NAME at the end of the access.
    pub member: TypeScriptProgramRange,
    /// Canonical unescaped member name.
    pub name: String,
    /// Exact supported checker declaration category.
    pub kind: TypeScriptProgramPropertyKind,
    /// Source-backed declaration selected in this same Program.
    pub target: TypeScriptProgramPropertyTarget,
    /// Other written declarations in the same complete member set.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alternatives: Vec<TypeScriptProgramPropertyTarget>,
}

/// Physical project declaration and own identifier selected for a property slot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramPropertyTarget {
    /// Virtual absolute source member in the same actual Program.
    pub path: String,
    /// Whole property or parameter evidence for effect proofs, or the declaration name for a member Reference.
    pub declaration: TypeScriptProgramRange,
    /// Exact written identifier inside the declaration.
    pub name: TypeScriptProgramRange,
    /// Exact declaration NAME of the assignment receiver's binding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assignment_owner: Option<TypeScriptProgramRange>,
    /// Final written declaration selected through this named export site.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub export_binding: Option<TypeScriptProgramPropertyExportBinding>,
}

/// One source-backed endpoint of a named export in a member declaration set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramPropertyExportBinding {
    /// Virtual project file containing the final binding.
    pub path: String,
    /// Exact declaration NAME of the final binding.
    pub name: TypeScriptProgramRange,
}

/// One qualified type reference through a source-backed UMD namespace alias.
///
/// The provider witnesses share the target's source. This observation does not
/// establish runtime dispatch, native symbol identity, or cross-Program agreement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramUmdTypeBinding {
    /// Virtual absolute project member containing the TypeScript type reference.
    pub source: String,
    /// Complete simple qualified name in decoded UTF-8.
    pub qualified: TypeScriptProgramRange,
    /// Written namespace alias identifier.
    pub qualifier: TypeScriptProgramRange,
    /// Written terminal type identifier.
    pub member: TypeScriptProgramRange,
    /// Exact unescaped terminal name shared by the reference and declaration.
    pub name: String,
    /// Type alias selected in the same Program.
    pub target: TypeScriptProgramUmdTypeTarget,
    /// Provider namespace declaration owning the target.
    pub namespace: TypeScriptProgramUmdTypeDeclaration,
    /// Same-provider export assignment and its identifier operand.
    pub export_assignment: TypeScriptProgramUmdTypeDeclaration,
    /// Same-provider global namespace export and its alias identifier.
    pub global_alias: TypeScriptProgramUmdTypeDeclaration,
}

/// One TypeAliasDeclaration and its exact name in a project declaration file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramUmdTypeTarget {
    /// Virtual absolute project member containing all provider witnesses.
    pub path: String,
    /// Compiler declaration interval, including its written modifiers.
    pub declaration: TypeScriptProgramRange,
    /// Exact declared identifier within the declaration.
    pub name: TypeScriptProgramRange,
}

/// One direct export assignment with a same-file Class as its selected value declaration.
///
/// The two named declarations attest the compiler's Class and Namespace merge.
/// This observation grants no runtime implementation or native symbol authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramExportEqualsBinding {
    /// Virtual absolute project declaration member containing all three sites.
    pub source: String,
    /// Whole written `export =` statement, including any terminating semicolon.
    pub statement: TypeScriptProgramRange,
    /// Exact plain identifier operand of the export assignment.
    pub operand: TypeScriptProgramRange,
    /// Unescaped identifier shared by the operand and both declarations.
    pub name: String,
    /// Same-file Class declaration selected as the compiler value declaration.
    pub target: TypeScriptProgramUmdTypeDeclaration,
    /// Same-file named Namespace declaration contributing to the merged symbol.
    pub namespace: TypeScriptProgramUmdTypeDeclaration,
}

/// One relative named import of an explicitly exported namespace TypeAlias.
///
/// The selected provider needs its own `export_equals_bindings` witness in the
/// same Program. Native declaration ownership and Program agreement are
/// downstream requirements for a graph binding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramExportEqualsNamedTypeBinding {
    /// Virtual absolute project member containing the import.
    pub importer: String,
    /// Full authored import statement.
    pub statement: TypeScriptProgramRange,
    /// Quoted relative module literal in that statement.
    pub module: TypeScriptProgramRange,
    /// Exact plain identifier used as both imported and local name.
    pub imported: TypeScriptProgramRange,
    /// Written spelling shared with the terminal TypeAlias.
    pub name: String,
    /// Whether the import, independently of its type-only target, has a written type modifier.
    pub import_type_only: bool,
    /// Virtual absolute declaration file selected by the module lookup.
    pub provider: String,
    /// Exact authored TypeAlias declaration and own identifier within the Namespace.
    pub target: TypeScriptProgramUmdTypeDeclaration,
}

/// A direct construction whose written callee names an authored UMD Export.
///
/// This records the lexical declaration selected for the name. The underlying
/// constructor signature and any runtime dispatch are outside this observation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramUmdConstructorAliasBinding {
    /// Virtual project member containing the authored construction.
    pub source: String,
    /// Exact written new expression in decoded UTF-8.
    pub construction: TypeScriptProgramRange,
    /// Direct, unescaped identifier callee.
    pub callee: TypeScriptProgramRange,
    /// Written spelling shared by the callee and global namespace alias.
    pub name: String,
    /// Authored namespace export declaration selected for the callee.
    pub target: TypeScriptProgramUmdConstructorAliasTarget,
}

/// The written global UMD export and the identifier it declares.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramUmdConstructorAliasTarget {
    /// Virtual project declaration member containing the namespace export.
    pub path: String,
    /// Whole written namespace export as observed by the compiler.
    pub declaration: TypeScriptProgramRange,
    /// The namespace export's own identifier.
    pub name: TypeScriptProgramRange,
}

/// Compiler declaration geometry and its own name in the same source file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramUmdTypeDeclaration {
    /// Exact decoder-relative compiler declaration interval.
    pub declaration: TypeScriptProgramRange,
    /// Identifier field or export-assignment operand inside the declaration.
    pub name: TypeScriptProgramRange,
}

/// One checker-reported template literal inside a direct source construction.
///
/// Acceptance correlates decoded source ranges and Program membership. A
/// consumer must separately authenticate host compiler pins, current physical
/// sources, native syntax and agreement across the applicable Programs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramVueTemplateWitness {
    /// Virtual project source containing the written construction and literal.
    pub source: String,
    /// Whole direct new expression in decoded UTF-8.
    pub construction: TypeScriptProgramRange,
    /// Bare, unescaped identifier after the written new keyword.
    pub callee: TypeScriptProgramRange,
    /// Exact written template property name.
    pub property: TypeScriptProgramRange,
    /// Whole single- or double-quoted value, including both delimiters.
    pub literal: TypeScriptProgramRange,
    /// Nonempty unescaped bytes between the literal delimiters.
    pub interior: TypeScriptProgramRange,
    /// Selected project entry and its written export.
    pub entry: TypeScriptProgramVueTemplateEndpoint,
    /// Selected project runtime and its written installer.
    pub runtime_installer: TypeScriptProgramVueTemplateEndpoint,
    /// Selected project compiler source and its written binding.
    pub compiler: TypeScriptProgramVueTemplateEndpoint,
}

/// One written endpoint range in a correlated project Program member.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramVueTemplateEndpoint {
    /// Exact virtual project path of the Program member.
    pub path: String,
    /// Written decoded UTF-8 range in the selected source member.
    pub span: TypeScriptProgramRange,
}
