//! Shared ownership for names written in TypeScript function type parameters.

use std::collections::{BTreeMap, BTreeSet};

use rootlight_cancel::Cancellation;
use rootlight_ir::SourceSpan;

use crate::{AdapterError, SinkError, SyntaxFact, SyntaxFactKind};

/// Recognizes the native capture of a function type's written parameter list.
#[must_use]
pub fn is_typescript_function_type_formals(fact: &SyntaxFact) -> bool {
    fact.kind() == SyntaxFactKind::Signature
        && fact.syntax_kind().as_str() == "typescript.function_type_formals.scope_type"
}

/// Associations between written parameter declarations and exact function type scopes.
#[derive(Default)]
pub struct TypeScriptFunctionTypeOwners {
    parameters: BTreeMap<u64, u64>,
    names: BTreeMap<u64, String>,
}

impl TypeScriptFunctionTypeOwners {
    /// Plans owners using the nearest captured lambda and its certified parameter list.
    ///
    /// `text` returns the written UTF-8 view for a span in the syntax transaction.
    ///
    /// # Errors
    /// Returns cancellation, source view, or accounting errors.
    pub fn new<'source>(
        facts: &[SyntaxFact],
        mut text: impl FnMut(SourceSpan) -> Result<&'source str, AdapterError>,
        cancellation: &Cancellation,
    ) -> Result<Self, AdapterError> {
        cancellation.check()?;
        let mut lists = Vec::new();
        for fact in facts {
            cancellation.check()?;
            if is_typescript_function_type_formals(fact) {
                lists.push(fact);
            }
        }
        if lists.is_empty() {
            return Ok(Self::default());
        }
        let mut by_id = BTreeMap::new();
        for fact in facts {
            cancellation.check()?;
            by_id.insert(fact.local_id(), fact);
        }
        let mut lists_by_scope = BTreeMap::new();
        for list in lists {
            if let Some(owner) = nearest_lambda(list, &by_id, cancellation)? {
                let entry = lists_by_scope.entry(owner.local_id()).or_insert(Some(list));
                if entry.is_some_and(|existing| existing.span() != list.span()) {
                    *entry = None;
                }
            }
        }
        let mut plan = Self::default();
        let mut owners = BTreeSet::new();
        for fact in facts {
            cancellation.check()?;
            if fact.kind() != SyntaxFactKind::Declaration
                || fact.syntax_kind().as_str() != "typescript.parameter.declaration"
            {
                continue;
            }
            let Some(owner) = nearest_lambda(fact, &by_id, cancellation)? else {
                continue;
            };
            if let Some(Some(list)) = lists_by_scope.get(&owner.local_id())
                && contains(list.span(), fact.span())
            {
                plan.parameters.insert(fact.local_id(), owner.local_id());
                owners.insert((
                    owner.span().start_byte(),
                    owner.span().end_byte(),
                    owner.local_id(),
                ));
            }
        }
        let mut positions = BTreeMap::new();
        // Source text anchors identity across offset changes. Identical types share a
        // digest and receive separate ordinals in their written order.
        for (_, _, id) in owners {
            let mut hasher = blake3::Hasher::new();
            for bytes in text(by_id[&id].span())?.as_bytes().chunks(64 * 1024) {
                cancellation.check()?;
                hasher.update(bytes);
            }
            let digest = hasher.finalize();
            let position = positions.entry(*digest.as_bytes()).or_insert(0usize);
            plan.names
                .insert(id, format!("scope@{digest}:{}", *position));
            *position = position
                .checked_add(1)
                .ok_or(SinkError::AccountingOverflow)?;
        }
        Ok(plan)
    }

    /// Returns the exact function type scope owning the parameter declaration.
    #[must_use]
    pub fn owner(&self, declaration: u64) -> Option<u64> {
        self.parameters.get(&declaration).copied()
    }

    /// Returns the offset-independent name of a function type scope with parameters.
    #[must_use]
    pub fn scope_name(&self, scope: u64) -> Option<&str> {
        self.names.get(&scope).map(String::as_str)
    }
}

fn nearest_lambda<'a>(
    mut fact: &'a SyntaxFact,
    by_id: &BTreeMap<u64, &'a SyntaxFact>,
    cancellation: &Cancellation,
) -> Result<Option<&'a SyntaxFact>, AdapterError> {
    let written = fact.span();
    while let Some(parent) = fact.parent().and_then(|id| by_id.get(&id).copied()) {
        cancellation.check()?;
        if parent.depth() >= fact.depth() || !contains(parent.span(), written) {
            break;
        }
        if parent.kind() == SyntaxFactKind::Scope
            && parent.syntax_kind().as_str() == "typescript.lambda.scope"
        {
            return Ok(Some(parent));
        }
        fact = parent;
    }
    Ok(None)
}

fn contains(outer: SourceSpan, inner: SourceSpan) -> bool {
    outer.file() == inner.file()
        && outer.start_byte() <= inner.start_byte()
        && outer.end_byte() >= inner.end_byte()
}
