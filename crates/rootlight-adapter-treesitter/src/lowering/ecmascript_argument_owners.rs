//! Restores the source-certified owner of native ECMAScript invocations.

use super::*;

const ARGUMENT_CALLBACK: &str = "ecmascript.argument_callback.signature";

impl TreeSitterStructuralArtifact {
    /// Returns exact operand and callback extents retained by the native parser.
    ///
    /// The caller checks the artifact's file and content digest against its source.
    /// No dispatch is inferred from this mapping.
    ///
    /// # Errors
    /// Returns cancellation or bounded allocation failure.
    pub fn ecmascript_argument_owners(
        &self,
        remaining_facts: &mut usize,
        cancellation: &Cancellation,
    ) -> Result<Option<Vec<(SourceSpan, SourceSpan)>>, AdapterError> {
        cancellation.check()?;
        if !self.syntax_partition_complete() {
            return Ok(None);
        }
        let facts = self.parse_output.facts();
        let Some(remaining) = remaining_facts.checked_sub(facts.len()) else {
            *remaining_facts = 0;
            return Ok(None);
        };
        *remaining_facts = remaining;

        let mut markers = Vec::new();
        for (index, fact) in facts.iter().enumerate() {
            check_periodically(index, cancellation)?;
            if fact.kind() == SyntaxFactKind::Signature
                && fact.syntax_kind().as_str() == ARGUMENT_CALLBACK
            {
                markers
                    .try_reserve(1)
                    .map_err(|_| SinkError::AllocationFailed)?;
                markers.push(fact);
            }
        }
        if markers.is_empty() {
            return Ok(Some(Vec::new()));
        }

        let mut by_id = HashMap::new();
        by_id
            .try_reserve(facts.len())
            .map_err(|_| SinkError::AllocationFailed)?;
        for (index, fact) in facts.iter().enumerate() {
            check_periodically(index, cancellation)?;
            if by_id.insert(fact.local_id(), fact).is_some() {
                return Ok(None);
            }
        }
        let mut result = Vec::new();
        result
            .try_reserve_exact(markers.len())
            .map_err(|_| SinkError::AllocationFailed)?;
        for marker in markers {
            cancellation.check()?;
            if marker.span().file() != self.file {
                return Ok(None);
            }
            let Some(owner) = callback_extent(marker, &by_id, cancellation)? else {
                return Ok(None);
            };
            result.push((marker.span(), owner));
        }
        result.sort_unstable_by_key(|&(site, _)| site);
        if result
            .windows(2)
            .any(|records| records[0].0 == records[1].0)
        {
            return Ok(None);
        }
        Ok(Some(result))
    }
}

fn callback_extent(
    marker: &SyntaxFact,
    facts: &HashMap<u64, &SyntaxFact>,
    cancellation: &Cancellation,
) -> Result<Option<SourceSpan>, AdapterError> {
    let mut child = marker;
    while let Some(parent) = child.parent().and_then(|id| facts.get(&id).copied()) {
        cancellation.check()?;
        let outer = parent.span();
        let inner = child.span();
        if parent.depth() >= child.depth()
            || outer.file() != inner.file()
            || outer.start_byte() > inner.start_byte()
            || outer.end_byte() < inner.end_byte()
        {
            return Ok(None);
        }
        if parent.kind() == SyntaxFactKind::Scope
            && matches!(
                parent.syntax_kind().as_str(),
                "typescript.lambda.scope" | "javascript.lambda.scope"
            )
        {
            return Ok(Some(outer));
        }
        child = parent;
    }
    Ok(None)
}
