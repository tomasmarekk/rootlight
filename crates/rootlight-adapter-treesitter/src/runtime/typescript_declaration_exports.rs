//! Certifies direct TypeAlias exports in complete TypeScript declaration files.
//! A top-level export clause or assignment disables the ambient export context.

use super::{AdapterError, Cancellation, QueryCandidate, SinkError, StructuralRole};
use tree_sitter::Node;

pub(super) fn implicit_type_aliases(
    root: Node<'_>,
    remaining: usize,
    cancellation: &Cancellation,
) -> Result<Vec<QueryCandidate>, AdapterError> {
    cancellation.check()?;
    if remaining == 0 || root.kind() != "program" || root.has_error() {
        return Ok(Vec::new());
    }

    let mut external = false;
    let mut aliases = Vec::new();
    let mut cursor = root.walk();
    for statement in root.named_children(&mut cursor) {
        cancellation.check()?;
        match statement.kind() {
            "import_statement" => external = true,
            "export_statement" => {
                // The binder distinguishes export modifiers on a declaration
                // from ExportDeclaration and ExportAssignment statements.
                if statement.child_by_field_name("declaration").is_none() {
                    return Ok(Vec::new());
                }
                external = true;
            }
            "ambient_declaration" | "module" | "internal_module" => return Ok(Vec::new()),
            "type_alias_declaration" => {
                if aliases.len() >= remaining
                    || statement
                        .child_by_field_name("name")
                        .is_none_or(|name| name.kind() != "type_identifier" || name.is_missing())
                {
                    return Ok(Vec::new());
                }
                aliases
                    .try_reserve(1)
                    .map_err(|_| SinkError::AllocationFailed)?;
                aliases.push(QueryCandidate {
                    start: statement.start_byte(),
                    end: statement.end_byte(),
                    role: StructuralRole::Signature,
                    syntax: "typescript.export_implicit_type_alias",
                    required: false,
                    native_depth: 1,
                });
            }
            _ => {}
        }
    }
    if external {
        Ok(aliases)
    } else {
        Ok(Vec::new())
    }
}
