//! Join an authenticated local construction to its anonymous initializer using the owning Variable.

use super::*;
pub(super) const FUNCTION: &str = "javascript.bound_constructor_function.declaration";
pub(super) const CALL: &str = "javascript.bound_function_constructor.call";

pub(super) fn targets<'a>(
    entities: &'a HashMap<u64, MaterializedEntity>,
    facts: &HashMap<u64, &SyntaxFact>,
    cancel: &Cancellation,
) -> Result<HashMap<&'a str, Option<SymbolId>>, AdapterError> {
    let mut initialized = HashMap::new();
    for (id, e) in entities {
        cancel.check()?;
        if e.record.language == "javascript"
            && e.record.kind == EntityKind::Function
            && e.record.canonical_name == "<anonymous>"
            && facts
                .get(id)
                .is_some_and(|f| f.syntax_kind().as_str() == FUNCTION)
            && let ContainerRef::Entity(owner) = e.direct_parent
        {
            initialized
                .try_reserve(1)
                .map_err(|_| SinkError::AllocationFailed)?;
            initialized
                .entry(owner)
                .and_modify(|a| *a = None)
                .or_insert(Some(e.record.id));
        }
    }
    let mut targets = HashMap::new();
    for owner in entities.values() {
        cancel.check()?;
        if owner.record.language == "javascript"
            && owner.record.kind == EntityKind::Variable
            && let Some(symbol) = initialized.get(&owner.record.id)
        {
            targets
                .try_reserve(1)
                .map_err(|_| SinkError::AllocationFailed)?;
            targets
                .entry(owner.record.canonical_name.as_str())
                .and_modify(|a| *a = None)
                .or_insert(*symbol);
        }
    }
    Ok(targets)
}
