//! Shared ownership of written Python expression scopes.

use std::collections::BTreeMap;

use rootlight_cancel::Cancellation;
use rootlight_ir::SourceSpan;

use crate::{
    AdapterError, SinkError, SyntaxFact, SyntaxFactKind, derive_structural_occurrence_identity,
};

const PYTHON_LAMBDA_DECLARATION: &str = "python.lambda.declaration";
const COMPUTED_CALLEE: &str = "python.computed_callee.call";
const FIRST_ITERABLE: &str = "python.first_comprehension_iterable.scope_type";
const DOCTEST_BODY: &str = "python.doctest_body.scope_type";
pub(crate) const DOCTEST_NAMESPACE: &str = "python.doctest_namespace.declaration";
pub(crate) const DOCTEST_FUNCTION: &str = "python.doctest_function.declaration";
const DOCTEST_FUNCTION_SCOPE_NAME: &str = "python.doctest_function_scope_name.definition";
const WRITTEN_NAME_LOAD: &str = "python.written_name_load.reference";
const IDENTIFIER_REFERENCE: &str = "python.identifier.reference";
const FROM_IMPORT_READ: &str = "python.from_import_read.reference";
const FROM_IMPORT_VALUE_READ: &str = "python.from_import_value_read.reference";

/// The lexical container and source-order identity of an anonymous expression.
pub struct PythonExpressionScope {
    /// Local syntax fact of the enclosing scope, if it is below the module.
    pub parent: Option<u64>,
    /// Distinguishes equal-kind expressions written in one lexical container.
    pub identity: [u8; 32],
    comprehension: bool,
    bounds: Vec<SourceSpan>,
}

/// Native expression scopes and their written evaluation boundaries.
#[derive(Default)]
pub struct PythonExpressionScopes {
    anonymous: BTreeMap<u64, PythonExpressionScope>,
    calls: BTreeMap<u64, Option<u64>>,
    direct_lambdas: BTreeMap<u64, u64>,
    doctest_functions: BTreeMap<u64, [u8; 32]>,
    name_owners: BTreeMap<u64, Option<u64>>,
}

impl PythonExpressionScopes {
    /// Fetch the scope declared by a native fact.
    pub fn get(&self, id: u64) -> Option<&PythonExpressionScope> {
        self.anonymous.get(&id)
    }

    /// Identify native expression scopes with comprehension evaluation rules.
    pub fn is_comprehension(&self, id: u64) -> bool {
        self.get(id).is_some_and(|scope| scope.comprehension)
    }

    /// Return the witnessed evaluation owner of an ordinary written call.
    /// An admitted site with no local owner belongs to the file module.
    pub fn call_owner(&self, id: u64) -> Option<Option<u64>> {
        self.calls.get(&id).copied()
    }

    /// Fetch the native lambda declaration that forms this call's entire callee.
    pub fn direct_lambda(&self, call: u64) -> Option<u64> {
        self.direct_lambdas.get(&call).copied()
    }

    /// Return the witnessed owner of a written call or ordinary name use.
    pub fn written_site_owner(&self, id: u64) -> Option<Option<u64>> {
        self.call_owner(id)
            .or_else(|| self.name_owners.get(&id).copied())
    }

    /// Identify a written function body independently of its transcript binding.
    pub fn doctest_function_identity(&self, id: u64) -> Option<[u8; 32]> {
        self.doctest_functions.get(&id).copied()
    }

    /// Find a named-expression binding owner outside its comprehension scopes.
    pub fn comprehension_binding_owner(&self, author: u64, site: SourceSpan) -> Option<u64> {
        let mut scope = self.get(author).filter(|scope| scope.comprehension)?;
        loop {
            if !inside_evaluation_scope(true, &scope.bounds, site) {
                return None;
            }
            let parent = scope.parent?;
            match self.get(parent) {
                Some(outer) if outer.comprehension => scope = outer,
                _ => return Some(parent),
            }
        }
    }

    /// Step outside expression owners whose body excludes this authored use.
    pub fn evaluation_owner(&self, mut owner: Option<u64>, site: SourceSpan) -> Option<u64> {
        while let Some(scope) = owner.and_then(|id| self.get(id)) {
            if inside_evaluation_scope(scope.comprehension, &scope.bounds, site) {
                break;
            }
            owner = scope.parent;
        }
        owner
    }
}

/// Whether the native label declares a lambda, comprehension, or doctest namespace.
pub fn is_python_anonymous_scope(label: &str) -> bool {
    matches!(label, PYTHON_LAMBDA_DECLARATION | DOCTEST_NAMESPACE) || is_python_comprehension(label)
}

pub(crate) fn is_python_comprehension(label: &str) -> bool {
    scope_marker(label) == Some(FIRST_ITERABLE)
}

fn scope_marker(label: &str) -> Option<&'static str> {
    match label {
        "python.function.declaration" | DOCTEST_FUNCTION => Some("python.function_body.scope_type"),
        "python.class.declaration" => Some("python.class_body.scope_type"),
        PYTHON_LAMBDA_DECLARATION => Some("python.lambda_body.scope_type"),
        DOCTEST_NAMESPACE => Some(DOCTEST_BODY),
        "python.list_comprehension.declaration"
        | "python.set_comprehension.declaration"
        | "python.dictionary_comprehension.declaration"
        | "python.generator_expression.declaration" => Some(FIRST_ITERABLE),
        _ => None,
    }
}

fn contains(outer: SourceSpan, inner: SourceSpan) -> bool {
    outer.file() == inner.file()
        && outer.start_byte() <= inner.start_byte()
        && inner.end_byte() <= outer.end_byte()
}

fn inside_evaluation_scope(comprehension: bool, bounds: &[SourceSpan], site: SourceSpan) -> bool {
    if comprehension {
        // The first comprehension iterable runs outside its expression scope.
        !bounds.iter().any(|bound| contains(*bound, site))
    } else {
        // Function, class, and lambda headers run outside their bodies.
        bounds.len() == 1 && contains(bounds[0], site)
    }
}

fn lexical_parent(
    site: &SyntaxFact,
    facts: &BTreeMap<u64, &SyntaxFact>,
    boundaries: &BTreeMap<u64, Vec<SourceSpan>>,
    cancellation: &Cancellation,
) -> Result<Option<Option<u64>>, AdapterError> {
    let mut parent = site.parent();
    let mut child_depth = site.depth();
    while let Some(id) = parent {
        cancellation.check()?;
        let Some(owner) = facts.get(&id).filter(|owner| owner.depth() < child_depth) else {
            return Ok(None);
        };
        let label = owner.syntax_kind().as_str();
        if label == "markdown.code_block.module" && contains(owner.span(), site.span()) {
            return Ok(Some(Some(id)));
        }
        if let Some(marker) = scope_marker(label) {
            let Some(bounds) = boundaries.get(&id) else {
                return Ok(None);
            };
            if marker != FIRST_ITERABLE && bounds.len() != 1 {
                return Ok(None);
            }
            if inside_evaluation_scope(marker == FIRST_ITERABLE, bounds, site.span()) {
                return Ok(Some(Some(id)));
            }
        }
        child_depth = owner.depth();
        parent = owner.parent();
    }
    Ok(Some(None))
}

/// Resolve written expression owners using complete native evaluation boundaries.
///
/// # Errors
/// Returns cancellation, allocation, or counter overflow errors.
pub fn python_expression_scopes<'a>(
    facts: impl IntoIterator<Item = &'a SyntaxFact>,
    cancellation: &Cancellation,
) -> Result<PythonExpressionScopes, AdapterError> {
    collect_scopes(facts, false, cancellation)
}

/// Resolve expression scopes and evaluation owners of ordinary written uses.
///
/// # Errors
/// Returns cancellation, allocation, or counter overflow errors.
pub fn python_expression_scopes_with_calls<'a>(
    facts: impl IntoIterator<Item = &'a SyntaxFact>,
    cancellation: &Cancellation,
) -> Result<PythonExpressionScopes, AdapterError> {
    collect_scopes(facts, true, cancellation)
}

fn collect_scopes<'a>(
    facts: impl IntoIterator<Item = &'a SyntaxFact>,
    include_calls: bool,
    cancellation: &Cancellation,
) -> Result<PythonExpressionScopes, AdapterError> {
    let mut by_id = BTreeMap::new();
    let mut boundaries = BTreeMap::<u64, Vec<SourceSpan>>::new();
    let mut anonymous = Vec::new();
    let mut calls = Vec::new();
    let mut doctest_names = Vec::new();
    let mut has_written_names = false;
    for fact in facts {
        cancellation.check()?;
        by_id.insert(fact.local_id(), fact);
        has_written_names |= include_calls
            && fact.kind() == SyntaxFactKind::Occurrence
            && matches!(
                fact.syntax_kind().as_str(),
                WRITTEN_NAME_LOAD | FROM_IMPORT_VALUE_READ
            );
        if fact.kind() == SyntaxFactKind::Declaration
            && is_python_anonymous_scope(fact.syntax_kind().as_str())
        {
            anonymous
                .try_reserve(1)
                .map_err(|_| SinkError::AllocationFailed)?;
            anonymous.push(fact);
        } else if fact.kind() == SyntaxFactKind::Occurrence
            && fact.syntax_kind().as_str() == DOCTEST_FUNCTION_SCOPE_NAME
        {
            doctest_names
                .try_reserve(1)
                .map_err(|_| SinkError::AllocationFailed)?;
            doctest_names.push(fact);
        } else if include_calls
            && fact.kind() == SyntaxFactKind::Occurrence
            && matches!(
                fact.syntax_kind().as_str(),
                "python.call.call"
                    | "python.qualified_call.call"
                    | "python.written_class_method.call"
                    | crate::python_scope_directives::GENERIC_ORIGIN_CALL
                    | COMPUTED_CALLEE
                    | "python.module_call_unavailable.call"
                    | "python.from_import_call.call"
            )
        {
            calls
                .try_reserve(1)
                .map_err(|_| SinkError::AllocationFailed)?;
            calls.push(fact);
        }
    }
    if anonymous.is_empty() && calls.is_empty() && doctest_names.is_empty() && !has_written_names {
        return Ok(PythonExpressionScopes::default());
    }
    for marker in by_id.values().filter(|fact| {
        fact.kind() == SyntaxFactKind::Signature
            && matches!(
                fact.syntax_kind().as_str(),
                "python.function_body.scope_type"
                    | "python.class_body.scope_type"
                    | "python.lambda_body.scope_type"
                    | DOCTEST_BODY
                    | FIRST_ITERABLE
            )
    }) {
        let mut parent = marker.parent();
        let mut child_depth = marker.depth();
        while let Some(id) = parent {
            cancellation.check()?;
            let Some(owner) = by_id.get(&id).filter(|owner| owner.depth() < child_depth) else {
                break;
            };
            if scope_marker(owner.syntax_kind().as_str()) == Some(marker.syntax_kind().as_str())
                && owner.span().start_byte() < marker.span().start_byte()
                && contains(owner.span(), marker.span())
            {
                let bounds = boundaries.entry(id).or_default();
                bounds
                    .try_reserve(1)
                    .map_err(|_| SinkError::AllocationFailed)?;
                bounds.push(marker.span());
                break;
            }
            child_depth = owner.depth();
            parent = owner.parent();
        }
    }
    anonymous.sort_by_key(|fact| (fact.span().start_byte(), fact.local_id()));
    let mut scopes = BTreeMap::new();
    let mut lambda_extents = BTreeMap::<SourceSpan, Option<u64>>::new();
    let mut positions = BTreeMap::<(Option<u64>, &str), u64>::new();
    for fact in anonymous {
        cancellation.check()?;
        let Some(parent) = lexical_parent(fact, &by_id, &boundaries, cancellation)? else {
            continue;
        };
        let label = fact.syntax_kind().as_str();
        let Some(bounds) = boundaries.get(&fact.local_id()) else {
            continue;
        };
        let comprehension = scope_marker(label) == Some(FIRST_ITERABLE);
        if !comprehension && bounds.len() != 1 {
            continue;
        }
        let next = positions.entry((parent, label)).or_default();
        let identity = derive_structural_occurrence_identity(
            "rootlight.python-written-scope/1",
            None,
            label,
            *next,
        );
        *next = next.checked_add(1).ok_or(SinkError::AccountingOverflow)?;
        let mut owned_bounds = Vec::new();
        owned_bounds
            .try_reserve_exact(bounds.len())
            .map_err(|_| SinkError::AllocationFailed)?;
        owned_bounds.extend_from_slice(bounds);
        if include_calls && label == PYTHON_LAMBDA_DECLARATION {
            lambda_extents
                .entry(fact.span())
                .and_modify(|previous| *previous = None)
                .or_insert(Some(fact.local_id()));
        }
        scopes.insert(
            fact.local_id(),
            PythonExpressionScope {
                parent,
                identity,
                comprehension,
                bounds: owned_bounds,
            },
        );
    }
    let mut call_owners = BTreeMap::new();
    let mut direct_lambdas = BTreeMap::new();
    for call in calls {
        cancellation.check()?;
        if let Some(owner) = lexical_parent(call, &by_id, &boundaries, cancellation)? {
            call_owners.insert(call.local_id(), owner);
            // The producer trims optional parentheses around the callee.
            // A lambda contained in a larger expression cannot donate its target.
            if call.syntax_kind().as_str() == COMPUTED_CALLEE
                && let Some(Some(lambda)) = lambda_extents.get(&call.span())
                && scopes
                    .get(lambda)
                    .is_some_and(|scope| scope.parent == owner)
            {
                direct_lambdas.insert(call.local_id(), *lambda);
            }
        }
    }
    doctest_names.sort_by_key(|name| (name.span().start_byte(), name.local_id()));
    let mut doctest_functions = BTreeMap::new();
    let mut next_in_transcript = BTreeMap::<u64, u64>::new();
    for name in doctest_names {
        cancellation.check()?;
        let Some(declaration) = name
            .parent()
            .and_then(|id| by_id.get(&id))
            .filter(|declaration| {
                declaration.kind() == SyntaxFactKind::Declaration
                    && declaration.syntax_kind().as_str() == DOCTEST_FUNCTION
                    && declaration.depth() < name.depth()
                    && contains(declaration.span(), name.span())
            })
        else {
            continue;
        };
        let Some(Some(transcript)) =
            lexical_parent(declaration, &by_id, &boundaries, cancellation)?
        else {
            continue;
        };
        if !by_id
            .get(&transcript)
            .is_some_and(|owner| owner.syntax_kind().as_str() == DOCTEST_NAMESPACE)
        {
            continue;
        }
        let ordinal = next_in_transcript.entry(transcript).or_default();
        let identity = derive_structural_occurrence_identity(
            "rootlight.python-doctest-function-scope/1",
            None,
            DOCTEST_FUNCTION_SCOPE_NAME,
            *ordinal,
        );
        *ordinal = ordinal
            .checked_add(1)
            .ok_or(SinkError::AccountingOverflow)?;
        doctest_functions.insert(declaration.local_id(), identity);
    }
    let mut name_owners = BTreeMap::new();
    if has_written_names {
        let mut witnessed_spans = BTreeMap::new();
        for read in by_id.values().filter(|fact| {
            fact.kind() == SyntaxFactKind::Occurrence
                && matches!(
                    fact.syntax_kind().as_str(),
                    WRITTEN_NAME_LOAD | FROM_IMPORT_VALUE_READ
                )
        }) {
            cancellation.check()?;
            let owner = lexical_parent(read, &by_id, &boundaries, cancellation)?;
            witnessed_spans
                .entry(read.span())
                .and_modify(|previous| *previous = None)
                .or_insert(owner);
            if let Some(owner) = owner {
                name_owners.insert(read.local_id(), owner);
            }
        }
        for reference in by_id.values().filter(|fact| {
            fact.kind() == SyntaxFactKind::Occurrence
                && matches!(
                    fact.syntax_kind().as_str(),
                    IDENTIFIER_REFERENCE | FROM_IMPORT_READ
                )
        }) {
            cancellation.check()?;
            if let Some(owner) = witnessed_spans.get(&reference.span()).copied().flatten() {
                name_owners.insert(reference.local_id(), owner);
            }
        }
    }
    Ok(PythonExpressionScopes {
        anonymous: scopes,
        calls: call_owners,
        direct_lambdas,
        doctest_functions,
        name_owners,
    })
}
