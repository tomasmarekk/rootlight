//! Shared source ownership for computed object methods, independent of evaluated keys.

use rootlight_cancel::Cancellation;
use rootlight_ir::SourceSpan;

use crate::{AdapterError, SyntaxFact, SyntaxFactKind};

/// Exact native witnesses for one source-owned computed object method.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TypeScriptComputedMethodEvidence {
    /// Complete method declaration.
    pub method: SourceSpan,
    /// Authored bracketed name; this is not an evaluated property key.
    pub name: SourceSpan,
    /// The method's own formal parameter list.
    pub parameters: SourceSpan,
    /// Complete executable statement block.
    pub body: SourceSpan,
    /// The immediate object expression's native scope.
    pub object: SourceSpan,
    /// Key expression evaluated in the object's outer lexical context.
    pub evaluation: SourceSpan,
    /// The method's actual callable scope.
    pub scope_local_id: u64,
    /// Its own bracketed NAME Definition.
    pub definition_local_id: u64,
    /// Exact object scope, also the key expression's evaluation parent.
    pub object_local_id: u64,
    /// Position among reserved computed method declarations in this object.
    pub source_order: u64,
}

fn contains(outer: SourceSpan, inner: SourceSpan) -> bool {
    outer.file() == inner.file()
        && outer.start_byte() <= inner.start_byte()
        && inner.start_byte() < inner.end_byte()
        && inner.end_byte() <= outer.end_byte()
}

fn lookup(facts: &[SyntaxFact], id: u64) -> Option<&SyntaxFact> {
    facts
        .binary_search_by_key(&id, SyntaxFact::local_id)
        .ok()
        .map(|i| &facts[i])
}

/// Authenticates exact wire parents without inferring an owner from containment.
///
/// Missing or ambiguous companions refuse this reserved route. Source order is
/// counted before companion admission, so a rejected earlier method cannot rename
/// a later member. The native producer certifies clean object-method CST roles.
///
/// # Errors
/// Returns cancellation; callers must not retry through ordinary name inference.
pub fn typescript_computed_method_evidence(
    facts: &[SyntaxFact],
    full: SourceSpan,
    declaration: &SyntaxFact,
    cancellation: &Cancellation,
) -> Result<Option<TypeScriptComputedMethodEvidence>, AdapterError> {
    cancellation.check()?;
    if declaration.kind() != SyntaxFactKind::Declaration
        || declaration.syntax_kind().as_str() != "typescript.computed_source_method.declaration"
        || !contains(full, declaration.span())
    {
        return Ok(None);
    }
    let Some(scope) = declaration.parent().and_then(|id| lookup(facts, id)) else {
        return Ok(None);
    };
    let Some(object) = scope.parent().and_then(|id| lookup(facts, id)) else {
        return Ok(None);
    };
    if scope.kind() != SyntaxFactKind::Scope
        || scope.syntax_kind().as_str() != "typescript.method.scope"
        || scope.span() != declaration.span()
        || scope.depth().checked_add(1) != Some(declaration.depth())
        || object.kind() != SyntaxFactKind::Scope
        || object.syntax_kind().as_str() != "typescript.object.scope"
        || object.depth().checked_add(1) != Some(scope.depth())
        || !contains(object.span(), scope.span())
        || object.span() == scope.span()
    {
        return Ok(None);
    }
    let mut name = None;
    let mut parameters = None;
    let mut body = None;
    let mut evaluation = None;
    let mut order = 0u64;
    for (index, fact) in facts.iter().enumerate() {
        if index.is_multiple_of(64) {
            cancellation.check()?;
        }
        if fact.kind() == SyntaxFactKind::Declaration
            && fact.syntax_kind().as_str() == "typescript.computed_source_method.declaration"
            && let Some(peer_scope) = fact.parent().and_then(|id| lookup(facts, id))
            && peer_scope.parent() == Some(object.local_id())
        {
            if fact.local_id() != declaration.local_id() && fact.span() == declaration.span() {
                return Ok(None);
            }
            if fact.span().start_byte() < declaration.span().start_byte() {
                order = order
                    .checked_add(1)
                    .ok_or(crate::SinkError::AccountingOverflow)?;
            }
        }
        if fact.parent() != Some(declaration.local_id()) {
            continue;
        }
        let slot = match (fact.kind(), fact.syntax_kind().as_str()) {
            (SyntaxFactKind::Occurrence, "typescript.computed_source_method.definition") => {
                &mut name
            }
            (SyntaxFactKind::Signature, "typescript.parameters.signature") => &mut parameters,
            (SyntaxFactKind::Signature, "typescript.computed_method_body.signature") => &mut body,
            (SyntaxFactKind::Signature, "typescript.computed_method_evaluation.signature") => {
                &mut evaluation
            }
            _ => continue,
        };
        if slot.replace(fact).is_some()
            || Some(fact.depth()) != declaration.depth().checked_add(1)
            || !contains(declaration.span(), fact.span())
        {
            return Ok(None);
        }
    }
    let (Some(name), Some(parameters), Some(body), Some(evaluation)) =
        (name, parameters, body, evaluation)
    else {
        return Ok(None);
    };
    if name.span().end_byte() > parameters.span().start_byte()
        || parameters.span().end_byte() > body.span().start_byte()
        || body.span().end_byte() != declaration.span().end_byte()
        || !contains(name.span(), evaluation.span())
        || evaluation.span().start_byte() <= name.span().start_byte()
        || evaluation.span().end_byte() >= name.span().end_byte()
    {
        return Ok(None);
    }
    let mut child = object;
    let mut module = false;
    let mut rooted = false;
    for _ in 0..=object.depth() {
        cancellation.check()?;
        if child.kind() == SyntaxFactKind::Root {
            rooted = child.parent().is_none() && child.span() == full && module;
            break;
        }
        let Some(parent) = child.parent().and_then(|id| lookup(facts, id)) else {
            break;
        };
        if parent.depth() >= child.depth()
            || !contains(parent.span(), child.span())
            || !contains(full, parent.span())
        {
            break;
        }
        module |= parent.kind() == SyntaxFactKind::Module && parent.span() == full;
        child = parent;
    }
    if !rooted {
        return Ok(None);
    }
    Ok(Some(TypeScriptComputedMethodEvidence {
        method: declaration.span(),
        name: name.span(),
        parameters: parameters.span(),
        body: body.span(),
        object: object.span(),
        evaluation: evaluation.span(),
        scope_local_id: scope.local_id(),
        definition_local_id: name.local_id(),
        object_local_id: object.local_id(),
        source_order: order,
    }))
}

/// Derives private source identity without evaluating the key or hashing body bytes.
#[must_use]
pub fn typescript_computed_method_identity(
    inherited: Option<[u8; 32]>,
    source_order: u64,
) -> [u8; 32] {
    let mut hash = blake3::Hasher::new_derive_key("rootlight.typescript-computed-method-source/1");
    match inherited {
        Some(identity) => {
            hash.update(&[1]);
            hash.update(&identity);
        }
        None => {
            hash.update(&[0]);
        }
    }
    hash.update(&source_order.to_be_bytes());
    *hash.finalize().as_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SyntaxKindLabel;
    use rootlight_ids::FileId;

    fn fact(
        id: u64,
        parent: Option<u64>,
        kind: SyntaxFactKind,
        label: &str,
        range: (u64, u64),
        depth: usize,
    ) -> SyntaxFact {
        SyntaxFact::new(
            id,
            parent,
            kind,
            SourceSpan::new(FileId::from_bytes([1; 20]), range.0, range.1).unwrap(),
            depth,
            SyntaxKindLabel::new(label).unwrap(),
        )
    }

    #[test]
    fn computed_method_evidence_requires_exact_companions_and_reserves_refused_source_order() {
        let mut facts = vec![
            fact(
                1,
                None,
                SyntaxFactKind::Root,
                "typescript.program.root",
                (0, 100),
                0,
            ),
            fact(
                2,
                Some(1),
                SyntaxFactKind::Module,
                "typescript.file.module",
                (0, 100),
                1,
            ),
            fact(
                3,
                Some(2),
                SyntaxFactKind::Scope,
                "typescript.object.scope",
                (10, 90),
                2,
            ),
            fact(
                4,
                Some(3),
                SyntaxFactKind::Scope,
                "typescript.method.scope",
                (20, 80),
                3,
            ),
            fact(
                5,
                Some(4),
                SyntaxFactKind::Declaration,
                "typescript.computed_source_method.declaration",
                (20, 80),
                4,
            ),
            fact(
                6,
                Some(5),
                SyntaxFactKind::Occurrence,
                "typescript.computed_source_method.definition",
                (20, 25),
                5,
            ),
            fact(
                7,
                Some(5),
                SyntaxFactKind::Signature,
                "typescript.parameters.signature",
                (25, 27),
                5,
            ),
            fact(
                8,
                Some(5),
                SyntaxFactKind::Signature,
                "typescript.computed_method_body.signature",
                (27, 80),
                5,
            ),
            fact(
                9,
                Some(5),
                SyntaxFactKind::Signature,
                "typescript.computed_method_evaluation.signature",
                (21, 24),
                5,
            ),
            // A reserved earlier declaration still owns its position even when
            // its remaining proof was refused or clipped by a trusted provider.
            fact(
                10,
                Some(11),
                SyntaxFactKind::Declaration,
                "typescript.computed_source_method.declaration",
                (11, 19),
                4,
            ),
            fact(
                11,
                Some(3),
                SyntaxFactKind::Scope,
                "typescript.method.scope",
                (11, 19),
                3,
            ),
        ];
        let cancellation = Cancellation::new();
        let full = facts[0].span();
        let proof = typescript_computed_method_evidence(&facts, full, &facts[4], &cancellation)
            .unwrap()
            .unwrap();
        assert_eq!(proof.source_order, 1);
        assert_eq!(proof.object_local_id, 3);
        assert_eq!(proof.definition_local_id, 6);
        assert_ne!(
            typescript_computed_method_identity(None, 0),
            typescript_computed_method_identity(None, 1)
        );
        assert_ne!(
            typescript_computed_method_identity(None, 1),
            typescript_computed_method_identity(Some([1; 32]), 1)
        );
        let valid = facts.clone();
        facts.retain(|fact| fact.local_id() != 9);
        assert!(
            typescript_computed_method_evidence(&facts, full, &facts[4], &cancellation)
                .unwrap()
                .is_none()
        );
        facts = valid;
        facts.push(fact(
            12,
            Some(5),
            SyntaxFactKind::Signature,
            "typescript.computed_method_body.signature",
            (27, 80),
            5,
        ));
        assert!(
            typescript_computed_method_evidence(&facts, full, &facts[4], &cancellation)
                .unwrap()
                .is_none()
        );
        cancellation.cancel(rootlight_cancel::CancellationReason::ClientRequest);
        assert!(
            typescript_computed_method_evidence(&facts, full, &facts[4], &cancellation).is_err()
        );
    }
}
