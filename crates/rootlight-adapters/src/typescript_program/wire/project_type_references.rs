//! Source-backed declaration sets selected at authored TypeScript identifiers.

use super::TypeScriptProgramRange;
use serde::{Deserialize, Serialize};

/// Per-program table. Each use refers to local declaration indices.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramProjectTypeReferences {
    /// Physical declarations shared by one or more uses.
    pub declarations: Vec<TypeScriptProgramProjectTypeDeclaration>,
    /// Authored sites in ascending file and byte order.
    pub uses: Vec<TypeScriptProgramProjectTypeUse>,
}

/// A named project declaration belonging to the complete checker symbol.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramProjectTypeDeclaration {
    /// Virtual project member containing the entire declaration.
    pub path: String,
    /// Full declaration including any written modifiers.
    pub full: TypeScriptProgramRange,
    /// Written declaration identifier inside the full span.
    pub name: TypeScriptProgramRange,
    /// Native declaration kind.
    pub kind: TypeScriptProgramProjectTypeKind,
    /// Decoded, unescaped written identifier.
    pub spelling: String,
}

/// Declaration kinds with source-owned type, qualifier, or ambient call identities.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TypeScriptProgramProjectTypeKind {
    /// An interface declaration.
    Interface,
    /// An explicitly declared type alias.
    TypeAlias,
    /// A named generic type parameter.
    TypeParameter,
    /// A class declaration.
    Class,
    /// An enum declaration.
    Enum,
    /// A named identifier namespace.
    Namespace,
    /// A function declaration in an ambient scope or a local overload group.
    Function,
    /// A typed constant declared in a project ambient scope.
    Constant,
}

/// One role-specific compiler use of a project declaration set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramProjectTypeUse {
    /// Virtual project member containing the use.
    pub source: String,
    /// Exact written identifier.
    pub site: TypeScriptProgramRange,
    /// Role of the written identifier in a type, reference, or call position.
    pub role: TypeScriptProgramProjectTypeRole,
    /// Identifier as written at the use; import aliases can differ from the declaration.
    pub spelling: String,
    /// Sorted, unique declaration indices including every physical contribution.
    pub targets: Vec<u32>,
}

/// The written role owned by this observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TypeScriptProgramProjectTypeRole {
    /// A written type identifier, including the terminal of a qualified type.
    TypeUse,
    /// A written qualifier or a value used in a type query.
    Reference,
    /// The written callee of a configured local overload.
    CallSite,
    /// An authored load of an ambient receiver.
    Read,
}
