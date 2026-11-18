//! Shared ownership for names written in TypeScript type signatures.

use std::collections::{BTreeMap, BTreeSet};

use rootlight_cancel::Cancellation;
use rootlight_ir::SourceSpan;

use crate::{AdapterError, SinkError, SyntaxFact, SyntaxFactKind};

/// Recognizes native evidence for a written type signature's parameter bounds.
#[must_use]
pub fn is_typescript_signature_parameter_metadata(fact: &SyntaxFact) -> bool {
    certified_scope_label(fact).is_some()
}

fn certified_scope_label(fact: &SyntaxFact) -> Option<&'static str> {
    if fact.kind() != SyntaxFactKind::Signature {
        return None;
    }
    match fact.syntax_kind().as_str() {
        "typescript.function_type_formals.scope_type"
        | "typescript.call_signature_formals.scope_type"
        | "typescript.construct_signature_formals.scope_type" => Some("typescript.lambda.scope"),
        "typescript.index_signature_parameter.scope_type" => {
            Some("typescript.index_signature.scope")
        }
        _ => None,
    }
}

/// Associations between written parameter declarations and exact type signature scopes.
#[derive(Default)]
pub struct TypeScriptSignatureParameterOwners {
    parameters: BTreeMap<u64, u64>,
    names: BTreeMap<u64, String>,
}

impl TypeScriptSignatureParameterOwners {
    /// Plans owners using the nearest relevant scope and its certified parameter bounds.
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
        let mut parameter_regions = Vec::new();
        for fact in facts {
            cancellation.check()?;
            if is_typescript_signature_parameter_metadata(fact) {
                parameter_regions.push(fact);
            }
        }
        if parameter_regions.is_empty() {
            return Ok(Self::default());
        }
        let mut by_id = BTreeMap::new();
        for fact in facts {
            cancellation.check()?;
            by_id.insert(fact.local_id(), fact);
        }
        let mut parameters_by_scope = BTreeMap::new();
        for region in parameter_regions {
            if let Some(owner) = nearest_signature_scope(region, &by_id, cancellation)?
                && certified_scope_label(region) == Some(owner.syntax_kind().as_str())
            {
                let entry = parameters_by_scope
                    .entry(owner.local_id())
                    .or_insert(Some(region));
                if entry.is_some_and(|existing| existing.span() != region.span()) {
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
            let Some(owner) = nearest_signature_scope(fact, &by_id, cancellation)? else {
                continue;
            };
            if let Some(Some(region)) = parameters_by_scope.get(&owner.local_id())
                && contains(region.span(), fact.span())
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

    /// Returns the exact source scope owning the parameter declaration.
    #[must_use]
    pub fn owner(&self, declaration: u64) -> Option<u64> {
        self.parameters.get(&declaration).copied()
    }

    /// Returns the offset-independent name of a type signature scope with parameters.
    #[must_use]
    pub fn scope_name(&self, scope: u64) -> Option<&str> {
        self.names.get(&scope).map(String::as_str)
    }
}

fn nearest_signature_scope<'a>(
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
        if parent.kind() == SyntaxFactKind::Scope {
            match parent.syntax_kind().as_str() {
                "typescript.lambda.scope" | "typescript.index_signature.scope" => {
                    return Ok(Some(parent));
                }
                // Object types in a formal annotation can declare their own methods.
                "typescript.method.scope"
                | "typescript.method_signature.scope"
                | "typescript.abstract_method.scope"
                | "typescript.function.scope"
                | "typescript.function_signature.scope" => break,
                _ => {}
            }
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
