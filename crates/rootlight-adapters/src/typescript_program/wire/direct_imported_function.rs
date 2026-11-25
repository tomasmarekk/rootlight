//! Typed source geometry for one configured directly imported Function call.

use serde::{Deserialize, Serialize};

use super::{TypeScriptProgramDirectClassImport, TypeScriptProgramRange};

/// A checker-selected written bare, nonoptional invocation through one direct import.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramDirectImportedFunctionCall {
    /// Virtual absolute project consumer path.
    pub source: String,
    /// Complete written invocation expression.
    pub call: TypeScriptProgramRange,
    /// Own written bare callee identifier.
    pub callee: TypeScriptProgramRange,
    /// The same written default or named runtime import shape used by Class construction.
    pub import: TypeScriptProgramDirectClassImport,
    /// Directly exported Function and its written body.
    pub target: TypeScriptProgramDirectFunctionTarget,
}

/// Exact physical declaration geometry in the directly selected project module.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramDirectFunctionTarget {
    /// Virtual absolute project provider path.
    pub path: String,
    /// Full authored Function declaration including its export modifier.
    pub declaration: TypeScriptProgramRange,
    /// Name of the directly selected declaration.
    pub name: TypeScriptProgramRange,
    /// Full Function body.
    pub body: TypeScriptProgramRange,
}
