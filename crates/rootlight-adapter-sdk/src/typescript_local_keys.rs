//! Shared joins for native TypeScript local unique-symbol wire certificates.
//! Raw CST census authority belongs to the producer; consumers still join accepted Variables.

use rootlight_cancel::Cancellation;
use rootlight_ir::SourceSpan;

use crate::{AdapterError, SyntaxFact, SyntaxFactKind};

const REFERENCE: &str = "typescript.computed_unique_symbol_key.reference";
const TARGET: &str = "typescript.computed_unique_symbol_target.signature";
const CONSTANT: &str = "typescript.unique_symbol_const.signature";
const ANNOTATION: &str = "typescript.unique_symbol_type.signature";

/// Exact raw witnesses for a certified module-local computed-key Reference.
///
/// These coordinates belong to the supplied facts. Local IDs are private parser
/// IDs, not normalized entity IDs. Callers must require accepted/materialized
/// Variable and own Definition records, matching identifier spelling, and map
/// coordinates to the physical immutable source before publishing evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TypeScriptLocalComputedKeyEvidence {
    /// Raw Variable declaration selected by the exact certificate.
    pub target_local_id: u64,
    /// That Variable's actual own raw NAME Definition.
    pub target_definition_local_id: u64,
    /// Complete variable_declarator, including its type annotation.
    pub declaration: SourceSpan,
    /// Exact Variable identifier NAME.
    pub declaration_name: SourceSpan,
    /// Exact predefined_type source for unique symbol.
    pub unique_symbol_annotation: SourceSpan,
    /// Exact inner-key Reference, excluding brackets.
    pub key_use: SourceSpan,
}

fn contains(outer: SourceSpan, inner: SourceSpan) -> bool {
    outer.file() == inner.file()
        && inner.start_byte() < inner.end_byte()
        && outer.start_byte() <= inner.start_byte()
        && inner.end_byte() <= outer.end_byte()
}

fn lookup(facts: &[SyntaxFact], id: u64) -> Option<&SyntaxFact> {
    facts
        .binary_search_by_key(&id, SyntaxFact::local_id)
        .ok()
        .map(|index| &facts[index])
}

fn rooted(
    fact: &SyntaxFact,
    facts: &[SyntaxFact],
    full: SourceSpan,
    cancel: &Cancellation,
) -> Result<bool, AdapterError> {
    let mut child = fact;
    let mut module = false;
    for _ in 0..=fact.depth() {
        cancel.check()?;
        if child.kind() == SyntaxFactKind::Root {
            return Ok(child.parent().is_none() && child.span() == full && module);
        }
        let Some(parent) = child.parent().and_then(|id| lookup(facts, id)) else {
            return Ok(false);
        };
        if parent.depth() >= child.depth()
            || !contains(parent.span(), child.span())
            || !contains(full, parent.span())
        {
            return Ok(false);
        }
        if parent.kind() == SyntaxFactKind::Module && parent.span() == full {
            module = true;
        }
        child = parent;
    }
    Ok(false)
}

/// Joins the exact native local-key route without name, namespace or import fallback.
///
/// `facts` must be sorted by their unique local IDs; `full` is their full module
/// source. Missing, duplicated or malformed witnesses return `None`, including
/// a reserved Reference whose companion facts were lost. The producer certifies
/// the complete raw binding/write census; this helper authenticates its wire and
/// full-source ancestry, not arbitrary TypeScript text. It owns no dynamic memory
/// and performs a fixed number of cancellable linear scans per selected Reference.
///
/// # Errors
/// Returns cancellation. A caller must not retry failure through ordinary lookup.
pub fn typescript_local_computed_key_evidence(
    facts: &[SyntaxFact],
    full: SourceSpan,
    reference: &SyntaxFact,
    cancellation: &Cancellation,
) -> Result<Option<TypeScriptLocalComputedKeyEvidence>, AdapterError> {
    cancellation.check()?;
    if reference.kind() != SyntaxFactKind::Occurrence
        || reference.syntax_kind().as_str() != REFERENCE
        || !contains(full, reference.span())
        || !rooted(reference, facts, full, cancellation)?
    {
        return Ok(None);
    }
    let mut target = None;
    for (index, fact) in facts.iter().enumerate() {
        if index.is_multiple_of(64) {
            cancellation.check()?;
        }
        if fact.kind() == SyntaxFactKind::Signature
            && fact.syntax_kind().as_str() == TARGET
            && fact.span().end_byte() == reference.span().end_byte()
            && contains(full, fact.span())
            && fact.span().start_byte() < reference.span().start_byte()
        {
            if target.is_some() {
                return Ok(None);
            }
            target = Some(fact);
        }
    }
    let Some(target) = target else {
        return Ok(None);
    };
    if !rooted(target, facts, full, cancellation)? {
        return Ok(None);
    }
    let mut constant = None;
    for (index, fact) in facts.iter().enumerate() {
        if index.is_multiple_of(64) {
            cancellation.check()?;
        }
        if fact.kind() == SyntaxFactKind::Signature
            && fact.syntax_kind().as_str() == CONSTANT
            && fact.span().start_byte() == target.span().start_byte()
            && fact.span().end_byte() <= reference.span().start_byte()
            && contains(target.span(), fact.span())
        {
            if constant.is_some() {
                return Ok(None);
            }
            constant = Some(fact);
        }
    }
    let Some(constant) = constant else {
        return Ok(None);
    };
    let Some(variable) = constant.parent().and_then(|id| lookup(facts, id)) else {
        return Ok(None);
    };
    let module = variable.parent().and_then(|id| lookup(facts, id));
    if variable.kind() != SyntaxFactKind::Declaration
        || variable.syntax_kind().as_str() != "typescript.variable.declaration"
        || variable.span() != constant.span()
        || variable.parent() != target.parent()
        || module
            .is_none_or(|parent| parent.kind() != SyntaxFactKind::Module || parent.span() != full)
        || variable.depth().checked_add(1) != Some(constant.depth())
        || !rooted(constant, facts, full, cancellation)?
    {
        return Ok(None);
    }
    let mut definition = None;
    let mut annotation = None;
    for (index, fact) in facts.iter().enumerate() {
        if index.is_multiple_of(64) {
            cancellation.check()?;
        }
        if fact.parent() == Some(variable.local_id())
            && fact.kind() == SyntaxFactKind::Occurrence
            && fact.syntax_kind().as_str() == "typescript.identifier.definition"
        {
            if definition.is_some() {
                return Ok(None);
            }
            definition = Some(fact);
        }
        if fact.parent() == Some(constant.local_id())
            && fact.kind() == SyntaxFactKind::Signature
            && fact.syntax_kind().as_str() == ANNOTATION
        {
            if annotation.is_some() {
                return Ok(None);
            }
            annotation = Some(fact);
        }
    }
    let (Some(definition), Some(annotation)) = (definition, annotation) else {
        return Ok(None);
    };
    if !contains(variable.span(), definition.span())
        || !contains(variable.span(), annotation.span())
        || variable.depth().checked_add(1) != Some(definition.depth())
        || definition.span().end_byte() >= annotation.span().start_byte()
        || constant.depth().checked_add(1) != Some(annotation.depth())
    {
        return Ok(None);
    }
    Ok(Some(TypeScriptLocalComputedKeyEvidence {
        target_local_id: variable.local_id(),
        target_definition_local_id: definition.local_id(),
        declaration: variable.span(),
        declaration_name: definition.span(),
        unique_symbol_annotation: annotation.span(),
        key_use: reference.span(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SyntaxKindLabel;
    use rootlight_ids::FileId;

    fn facts() -> Vec<SyntaxFact> {
        let file = FileId::from_bytes([3; 20]);
        [
            (
                0,
                None,
                SyntaxFactKind::Root,
                0,
                100,
                0,
                "typescript.program.root",
            ),
            (
                1,
                Some(0),
                SyntaxFactKind::Module,
                0,
                100,
                1,
                "typescript.program.module",
            ),
            (
                2,
                Some(1),
                SyntaxFactKind::Declaration,
                10,
                35,
                2,
                "typescript.variable.declaration",
            ),
            (
                3,
                Some(2),
                SyntaxFactKind::Occurrence,
                10,
                13,
                3,
                "typescript.identifier.definition",
            ),
            (4, Some(2), SyntaxFactKind::Signature, 10, 35, 3, CONSTANT),
            (5, Some(4), SyntaxFactKind::Signature, 20, 35, 4, ANNOTATION),
            (6, Some(1), SyntaxFactKind::Signature, 10, 63, 2, TARGET),
            (7, Some(1), SyntaxFactKind::Occurrence, 60, 63, 2, REFERENCE),
        ]
        .into_iter()
        .map(|(id, parent, kind, start, end, depth, label)| {
            SyntaxFact::new(
                id,
                parent,
                kind,
                SourceSpan::new(file, start, end).unwrap(),
                depth,
                SyntaxKindLabel::new(label).unwrap(),
            )
        })
        .collect()
    }

    #[test]
    fn local_key_wire_requires_exact_complete_unique_witnesses() {
        let all = facts();
        let reference = &all[7];
        let cancel = Cancellation::new();
        let proof = typescript_local_computed_key_evidence(&all, all[0].span(), reference, &cancel)
            .unwrap()
            .unwrap();
        assert_eq!(proof.target_local_id, 2);
        assert_eq!(proof.target_definition_local_id, 3);
        for missing in [2, 3, 4, 5, 6] {
            let reduced: Vec<_> = all
                .iter()
                .filter(|fact| fact.local_id() != missing)
                .cloned()
                .collect();
            assert!(
                typescript_local_computed_key_evidence(&reduced, all[0].span(), reference, &cancel)
                    .unwrap()
                    .is_none()
            );
        }
        for duplicate in [3usize, 4, 5, 6] {
            let mut repeated = all.clone();
            let old = &all[duplicate];
            repeated.push(SyntaxFact::new(
                8,
                old.parent(),
                old.kind(),
                old.span(),
                old.depth(),
                old.syntax_kind().clone(),
            ));
            assert!(
                typescript_local_computed_key_evidence(
                    &repeated,
                    all[0].span(),
                    reference,
                    &cancel
                )
                .unwrap()
                .is_none()
            );
        }
        assert!(
            typescript_local_computed_key_evidence(
                &all,
                SourceSpan::new(all[0].span().file(), 0, 99).unwrap(),
                reference,
                &cancel
            )
            .unwrap()
            .is_none()
        );
        let mut nested = all.clone();
        nested.push(SyntaxFact::new(
            8,
            Some(1),
            SyntaxFactKind::Declaration,
            SourceSpan::new(all[0].span().file(), 1, 90).unwrap(),
            2,
            SyntaxKindLabel::new("typescript.function.declaration").unwrap(),
        ));
        for id in [2usize, 6] {
            let fact = &all[id];
            nested[id] = SyntaxFact::new(
                fact.local_id(),
                Some(8),
                fact.kind(),
                fact.span(),
                3,
                fact.syntax_kind().clone(),
            );
        }
        for (id, depth) in [(3usize, 4), (4, 4), (5, 5)] {
            let fact = &all[id];
            nested[id] = SyntaxFact::new(
                fact.local_id(),
                fact.parent(),
                fact.kind(),
                fact.span(),
                depth,
                fact.syntax_kind().clone(),
            );
        }
        assert!(
            typescript_local_computed_key_evidence(&nested, all[0].span(), reference, &cancel)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn local_key_wire_propagates_cancellation_without_lookup_fallback() {
        let all = facts();
        let cancel = Cancellation::new();
        cancel.cancel(rootlight_cancel::CancellationReason::ClientRequest);
        assert!(
            typescript_local_computed_key_evidence(&all, all[0].span(), &all[7], &cancel).is_err()
        );
    }
}
