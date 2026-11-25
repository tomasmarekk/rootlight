//! Selected-name transport for one explicit remote re-export.
//! Each range belongs to immutable Program input bytes. Route and graph
//! custody are checked before these observations authorize an index change.

use serde::{Deserialize, Serialize};

use super::TypeScriptProgramRange;

/// A configured Program's single authored Interface selected by a named import.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramExplicitNamedInterfaceReexport {
    /// Virtual absolute path of the project consumer.
    pub source: String,
    /// First hop's existing statement and literal coordinates, plus the imported name.
    pub import: TypeScriptProgramExplicitInterfaceImport,
    /// Second hop's existing statement and literal coordinates, plus both written name fields.
    pub barrel: TypeScriptProgramExplicitInterfaceReexport,
    /// The only selected authored declaration in the physical terminal module.
    pub target: TypeScriptProgramExplicitInterfaceTarget,
}

/// Written unaliased non-type-only name and its ordinary module observation.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramExplicitInterfaceImport {
    /// Complete import statement in the consumer.
    pub statement: TypeScriptProgramRange,
    /// Quoted module literal in that statement.
    pub module_literal: TypeScriptProgramRange,
    /// Exact selected name in the statement's named import list.
    pub name: TypeScriptProgramRange,
}

/// One ordinary explicit remote re-export in the selected barrel.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramExplicitInterfaceReexport {
    /// Virtual absolute path of the project barrel.
    pub path: String,
    /// Complete export statement in the barrel.
    pub statement: TypeScriptProgramRange,
    /// Quoted module literal in that statement.
    pub module_literal: TypeScriptProgramRange,
    /// Exported name matching the unaliased consumer import.
    pub public: TypeScriptProgramRange,
    /// Name read from the terminal module, possibly the public span itself.
    pub remote: TypeScriptProgramRange,
}

/// The directly exported Interface and its written Definition token.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TypeScriptProgramExplicitInterfaceTarget {
    /// Virtual absolute path of the terminal project source.
    pub path: String,
    /// Complete declaration beginning with its written export modifier.
    pub declaration: TypeScriptProgramRange,
    /// Exact Interface name in that declaration.
    pub name: TypeScriptProgramRange,
}
