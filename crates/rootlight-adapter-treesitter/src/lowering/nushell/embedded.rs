//! Authenticate written Nu names in independently parsed Markdown bodies.
//! Body-local parsing contributes names only; the host keeps source identity,
//! and standalone Nu binding trees are never synthesized for an example.

use super::{Names, name_census, step};
use crate::source_view::NativeSourceView;
use rootlight_adapter_sdk::{
    AdapterDiagnostic, AdapterError, SinkError, SyntaxFact, SyntaxFactKind,
};
use rootlight_cancel::Cancellation;
use rootlight_ids::ContentHash;
use rootlight_ir::{SourceRef, SourceSpan};
use std::collections::HashMap;

type Group<'a> = (&'a SyntaxFact, Vec<&'a SyntaxFact>);

pub(super) fn names(
    facts: &[SyntaxFact],
    diagnostics: &[AdapterDiagnostic],
    source: &SourceRef,
    original: &[u8],
    view: &NativeSourceView<'_>,
    maximum: usize,
    cancel: &Cancellation,
) -> Result<Names, AdapterError> {
    let mut names = Names::new();
    if maximum == 0
        || facts.len() > maximum
        || source.span().start_byte() != 0
        || u64::try_from(original.len()).ok() != Some(source.span().end_byte())
        || view.physical_bytes() != original.len()
    {
        return Ok(names);
    }
    let mut remaining = maximum;
    let mut hash = blake3::Hasher::new();
    for chunk in original.chunks(64) {
        if !step(&mut remaining, cancel)? {
            return Ok(names);
        }
        hash.update(chunk);
    }
    if ContentHash::from_bytes(*hash.finalize().as_bytes()) != source.content_hash() {
        return Ok(names);
    }
    for diagnostic in diagnostics {
        if !step(&mut remaining, cancel)? || diagnostic.code().as_str() == "syntax-extraction-limit"
        {
            return Ok(names);
        }
    }
    let logical = view.as_bytes();
    let mut by_id = HashMap::new();
    by_id
        .try_reserve(facts.len())
        .map_err(|_| SinkError::AllocationFailed)?;
    let mut root = None;
    let mut blocks = Vec::new();
    for fact in facts {
        if !step(&mut remaining, cancel)?
            || fact.span().file() != source.span().file()
            || usize::try_from(fact.span().end_byte()).map_or(true, |end| end > logical.len())
            || by_id.insert(fact.local_id(), fact).is_some()
        {
            return Ok(names);
        }
        if fact.kind() == SyntaxFactKind::Root
            && (root.replace(fact).is_some()
                || fact.syntax_kind().as_str() != "markdown.file.root"
                || fact.parent().is_some()
                || fact.span().start_byte() != 0
                || usize::try_from(fact.span().end_byte()).ok() != Some(logical.len()))
        {
            return Ok(names);
        }
        if fact.kind() == SyntaxFactKind::Module
            && fact.syntax_kind().as_str() == "markdown.code_block.module"
        {
            blocks
                .try_reserve(1)
                .map_err(|_| SinkError::AllocationFailed)?;
            blocks.push(fact);
        }
    }
    let Some(root) = root else {
        return Ok(names);
    };
    crate::runtime::sort_cancellable_by(&mut blocks, cancel, |a, b| {
        a.span().start_byte().cmp(&b.span().start_byte())
    })?;
    for pair in blocks.windows(2) {
        if !step(&mut remaining, cancel)? || pair[0].span().end_byte() > pair[1].span().start_byte()
        {
            return Ok(names);
        }
    }
    let mut groups: Vec<Group<'_>> = Vec::new();
    groups
        .try_reserve_exact(blocks.len())
        .map_err(|_| SinkError::AllocationFailed)?;
    groups.extend(blocks.into_iter().map(|block| (block, Vec::new())));
    for fact in facts {
        if !step(&mut remaining, cancel)? {
            return Ok(names);
        }
        let position = groups
            .partition_point(|(block, _)| block.span().start_byte() <= fact.span().start_byte());
        if let Some((block, group)) = position
            .checked_sub(1)
            .and_then(|index| groups.get_mut(index))
            && contains(block.span(), fact.span())
        {
            group
                .try_reserve(1)
                .map_err(|_| SinkError::AllocationFailed)?;
            group.push(fact);
        } else if fact.syntax_kind().as_str().starts_with("nu.") {
            return Ok(names);
        }
    }
    for (block, group) in groups {
        let Some(body) = body_frame(block, &group, root, &by_id, &mut remaining, cancel)? else {
            if remaining == 0 {
                return Ok(Names::new());
            }
            continue;
        };
        let Some((start, end)) = usize::try_from(body.start_byte())
            .ok()
            .zip(usize::try_from(body.end_byte()).ok())
        else {
            return Ok(Names::new());
        };
        let Some(bytes) = logical.get(start..end) else {
            return Ok(Names::new());
        };
        let Some(census) = name_census(bytes, &mut remaining, cancel)? else {
            return Ok(Names::new());
        };
        if census.tree.root_node().has_error() {
            continue;
        }
        for ((declaration, name, kind), ()) in census.names {
            if !step(&mut remaining, cancel)? {
                return Ok(Names::new());
            }
            let projected = |range: (usize, usize)| {
                if range.0 >= range.1 || range.1 > bytes.len() {
                    return None;
                }
                Some((start.checked_add(range.0)?, start.checked_add(range.1)?))
            };
            let Some((declaration, name)) = projected(declaration).zip(projected(name)) else {
                return Ok(Names::new());
            };
            names
                .try_reserve(1)
                .map_err(|_| SinkError::AllocationFailed)?;
            names.insert((declaration, name, kind), ());
        }
    }
    Ok(names)
}

fn body_frame<'a>(
    block: &'a SyntaxFact,
    group: &[&'a SyntaxFact],
    root: &'a SyntaxFact,
    by_id: &HashMap<u64, &'a SyntaxFact>,
    remaining: &mut usize,
    cancel: &Cancellation,
) -> Result<Option<SourceSpan>, AdapterError> {
    if !reaches(block, root.local_id(), by_id, remaining, cancel)? {
        return Ok(None);
    }
    let mut module = None;
    let mut invalid = false;
    for &fact in group {
        if !step(remaining, cancel)? {
            return Ok(None);
        }
        if fact.kind() == SyntaxFactKind::Module && fact.syntax_kind().as_str() == "nu.file.module"
        {
            invalid |= module.replace(fact).is_some();
        }
    }
    let Some(module) = module.filter(|_| !invalid) else {
        return Ok(None);
    };
    let body = module.span();
    if body.start_byte() >= body.end_byte()
        || !contains(block.span(), body)
        || !reaches(module, block.local_id(), by_id, remaining, cancel)?
    {
        return Ok(None);
    }
    let mut clean = false;
    let mut modules = 0_u8;
    let mut scopes = 0_u8;
    let mut scope = None;
    for &fact in group {
        if !step(remaining, cancel)? {
            return Ok(None);
        }
        let label = fact.syntax_kind().as_str();
        if label.starts_with("markdown.")
            && label.contains("code_")
            && label.ends_with(".signature")
            && overlaps(body, fact.span())
        {
            invalid |= clean
                || fact.kind() != SyntaxFactKind::Signature
                || label != "markdown.code_parsed.signature"
                || fact.span() != block.span()
                || !reaches(fact, block.local_id(), by_id, remaining, cancel)?;
            clean = true;
        }
        if fact.span() == body {
            match fact.kind() {
                SyntaxFactKind::Module => modules = modules.saturating_add(1).min(2),
                SyntaxFactKind::Scope => {
                    scopes = scopes.saturating_add(1).min(2);
                    if label == "nu.scope.scope" {
                        invalid |= scope.replace(fact).is_some();
                    }
                }
                _ => {}
            }
        }
        if !contains(body, fact.span()) {
            invalid |= label.starts_with("nu.");
            continue;
        }
        if label == "markdown.continuation.signature"
            && fact.kind() == SyntaxFactKind::Signature
            && fact.span().start_byte() == fact.span().end_byte()
            && fact
                .parent()
                .and_then(|id| by_id.get(&id))
                .is_some_and(|owner| {
                    owner.kind() == SyntaxFactKind::Scope
                        && owner.syntax_kind().as_str() == "nu.scope.scope"
                        && contains(body, owner.span())
                })
            && reaches(fact, module.local_id(), by_id, remaining, cancel)?
        {
            // Continuation anchors can belong to a declaration's scope. Their
            // zero-width metadata contributes no Nu name or binding authority.
            continue;
        }
        invalid |= fact.kind() == SyntaxFactKind::ErrorRecovery
            || !label.starts_with("nu.")
            || (fact.local_id() != module.local_id()
                && !reaches(fact, module.local_id(), by_id, remaining, cancel)?);
    }
    Ok((!invalid
        && clean
        && modules == 1
        && scopes == 1
        && scope.is_some_and(|scope| scope.parent() == Some(module.local_id())))
    .then_some(body))
}

fn contains(owner: SourceSpan, child: SourceSpan) -> bool {
    owner.file() == child.file()
        && owner.start_byte() <= child.start_byte()
        && child.end_byte() <= owner.end_byte()
}

fn overlaps(left: SourceSpan, right: SourceSpan) -> bool {
    left.file() == right.file()
        && left.start_byte() < right.end_byte()
        && right.start_byte() < left.end_byte()
}

fn reaches<'a>(
    mut child: &'a SyntaxFact,
    owner: u64,
    by_id: &HashMap<u64, &'a SyntaxFact>,
    remaining: &mut usize,
    cancel: &Cancellation,
) -> Result<bool, AdapterError> {
    for _ in 0..by_id.len() {
        if !step(remaining, cancel)? {
            return Ok(false);
        }
        let Some(parent) = child.parent().and_then(|id| by_id.get(&id)).copied() else {
            return Ok(false);
        };
        if parent.depth() >= child.depth() || !contains(parent.span(), child.span()) {
            return Ok(false);
        }
        if parent.local_id() == owner {
            return Ok(true);
        }
        child = parent;
    }
    Ok(false)
}
