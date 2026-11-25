//! Typed compiler transport for a direct construction through a written import.
//! All coordinates refer to the immutable request text. Native call authority
//! requires the resolver to join these observations to current parser facts.

use serde::{Deserialize, Serialize};

use super::TypeScriptProgramRange;

/// One configured Program's observation of a direct relative Class construction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramDirectImportedClassConstruction {
    /// Virtual absolute path to the project source containing the call.
    pub source: String,
    /// Complete written construction expression.
    pub construction: TypeScriptProgramRange,
    /// Written bare callee identifier within the construction.
    pub callee: TypeScriptProgramRange,
    /// Statement, module literal, and written local binding in the same source.
    pub import: TypeScriptProgramDirectClassImport,
    /// Written runtime re-exports, in order from the consumer's selected module.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reexports: Vec<super::TypeScriptProgramExplicitInterfaceReexport>,
    /// Direct authored Class and the selected explicit constructor with a body.
    pub target: TypeScriptProgramDirectClassTarget,
}

/// Written runtime default or named ESM binding in the consuming source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramDirectClassImport {
    /// Full import declaration, including a terminator when written.
    pub statement: TypeScriptProgramRange,
    /// Quoted module literal matched to the existing observed import.
    pub module_literal: TypeScriptProgramRange,
    /// Written local identifier, including the local side of a renamed import.
    pub local: TypeScriptProgramRange,
    /// Written imported identifier for a named import. The default clause omits it.
    #[serde(
        default,
        deserialize_with = "super::optional_value",
        skip_serializing_if = "Option::is_none"
    )]
    pub imported: Option<TypeScriptProgramRange>,
}

/// The exact selected physical Class and its written constructor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramDirectClassTarget {
    /// Virtual absolute path to the selected project source.
    pub path: String,
    /// Full Class declaration starting at the written export modifier.
    pub declaration: TypeScriptProgramRange,
    /// Class name within the declaration.
    pub name: TypeScriptProgramRange,
    /// Full explicit constructor declaration within that Class.
    pub constructor: TypeScriptProgramRange,
    /// Body of the constructor selected by the compiler.
    pub body: TypeScriptProgramRange,
}
