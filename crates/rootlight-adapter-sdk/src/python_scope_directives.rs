//! Join native Python scope witnesses to written declarations within the same source.

use std::collections::HashMap;

use rootlight_cancel::Cancellation;
use rootlight_ids::FileId;
use rootlight_ir::{OccurrenceRole, SourceSpan};

use crate::python_expression_scopes::{
    DOCTEST_FUNCTION, DOCTEST_NAMESPACE, is_python_comprehension,
};
use crate::{AdapterError, SinkError, SyntaxFact, SyntaxFactKind};

const GLOBAL: &str = "python.global_directive.reference";
const NONLOCAL: &str = "python.nonlocal_directive.reference";
const UNKNOWN: &str = "python.scope_directive_unavailable.reference";
const BEFORE: &str = "python.scope_target_before.signature";
const AFTER: &str = "python.scope_target_after.signature";
const VARIABLE: &str = "python.directive_variable.declaration";
const NAME: &str = "python.directive_variable_name.definition";
const TYPE_PARAMETER: &str = "python.type_parameter.declaration";
const TYPE_PARAMETER_NAME: &str = "python.type_parameter.definition";
const FORMAL: &str = "python.parameter.declaration";
const IDENTIFIER_DEFINITION: &str = "python.identifier.definition";
const ITERATION_VARIABLE: &str = "python.comprehension_variable.declaration";
const ITERATION_NAME: &str = "python.comprehension_variable_name.definition";
const FUNCTION_ITERATION_VARIABLE: &str = "python.local_iteration_variable.declaration";
const FUNCTION_ITERATION_NAME: &str = "python.local_iteration_variable_name.definition";
const LOCAL_ASSIGNMENT_WRITE: &str = "python.local_assignment_write.reference";
const REPEATED_INITIAL_WRITE: &str = "python.rebound_local_initial_write.reference";
const REPEATED_UPDATE: &str = "python.rebound_local_write.reference";
const ENCLOSING_ASSIGNMENT_WRITE: &str = "python.enclosing_assignment_write.reference";
const ENCLOSING_ASSIGNMENT_REFERENCE: &str = "python.enclosing_assignment_read.reference";
const ENCLOSING_ASSIGNMENT_READ: &str = "python.enclosing_assignment_value_read.reference";
const MODULE_CONTEXT_DECLARATION: &str = "python.module_context_variable.declaration";
const MODULE_CONTEXT_NAME: &str = "python.module_context_variable_name.definition";
const MODULE_ASSIGNMENT_DECLARATION: &str = "python.module_variable.declaration";
const MODULE_ASSIGNMENT_NAME: &str = "python.module_variable_name.definition";
const RECEIVER_FIELD: &str = "python.receiver_field.declaration";
const RECEIVER_SLOT_FIELD: &str = "python.receiver_slot_field.declaration";
const RECEIVER_SLOT_NAME: &str = "python.receiver_slot_field_name.definition";
const RECEIVER_FIELD_NAME: &str = "python.receiver_field_name.definition";
const RECEIVER_FIELD_INITIAL_WRITE: &str = "python.receiver_field_initial_write.reference";
const DOCTEST_NAME: &str = "python.doctest_binding_name.definition";
const DOCTEST_VARIABLE: &str = "python.doctest_variable.declaration";
const DOCTEST_PARAMETER: &str = "python.doctest_parameter.declaration";
const DOCTEST_PARAMETER_NAME: &str = "python.doctest_parameter_name.definition";
const DOCTEST_REPEATED_WRITE: &str = "python.doctest_repeated_write.reference";
const DOCTEST_NESTED_REFERENCE: &str = "python.doctest_nested_reference.reference";
const DOCTEST_NESTED_READ: &str = "python.doctest_nested_value_read.reference";
const CLASS_METHOD_CALL: &str = "python.written_class_method.call";
const CLASS_METHOD_TARGET: &str = "python.class_method_target.signature";
const FROM_IMPORT_TARGET: &str = "python.from_import_target.signature";
const FROM_IMPORT_READ: &str = "python.from_import_read.reference";
const FROM_IMPORT_VALUE_READ: &str = "python.from_import_value_read.reference";
const LOCAL_CALLABLE_READ: &str = "python.local_callable_read.reference";
const LOCAL_CALLABLE_VALUE_READ: &str = "python.local_callable_value_read.reference";
const LOCAL_CALLABLE_CALL: &str = "python.declared_local_callable.call";
pub(crate) const GENERIC_ORIGIN_CALL: &str = "python.generic_origin.call";
pub(crate) const DOCTEST_GENERIC_ORIGIN_CALL: &str = "python.doctest_generic_origin.call";
const GENERIC_ORIGIN_BEFORE: &str = "python.generic_origin_before.signature";
const GENERIC_ORIGIN_AFTER: &str = "python.generic_origin_after.signature";
const RETURNED_FUNCTION_CALL: &str = "python.returned_function.call";
const DOCTEST_RETURNED_FUNCTION_CALL: &str = "python.doctest_returned_function.call";
const DECORATED_RETURNED_FUNCTION: &str = "python.decorated_returned_function.call";
const RETURNED_FUNCTION_BEFORE: &str = "python.returned_function_before.signature";
const RETURNED_FUNCTION_AFTER: &str = "python.returned_function_after.signature";
const DECORATOR_FACTORY_TARGET: &str = "python.decorator_factory_target.signature";

/// A qualified call with an exact written import alias for its receiver.
pub const PYTHON_MODULE_MEMBER_CALL: &str = "python.module_member_call.call";

/// Anchors each certified occurrence to its declaration and written-name fact IDs.
pub type PythonScopeTargets = HashMap<(SourceSpan, OccurrenceRole), (u64, u64)>;

/// Identify uses that require a written type parameter binding.
pub fn python_type_parameter_use_role(label: &str) -> Option<OccurrenceRole> {
    match label {
        "python.type_parameter_use.reference" => Some(OccurrenceRole::TypeUse),
        "python.type_parameter_value.reference" => Some(OccurrenceRole::Reference),
        "python.type_parameter_value_read.reference" => Some(OccurrenceRole::Read),
        _ => None,
    }
}

/// Identify reads that require a written parameter in an enclosing function.
pub fn python_captured_formal_role(label: &str) -> Option<OccurrenceRole> {
    match label {
        "python.captured_formal_read.reference" => Some(OccurrenceRole::Reference),
        "python.captured_formal_value_read.reference" => Some(OccurrenceRole::Read),
        _ => comprehension_formal_role(label),
    }
}

fn comprehension_formal_role(label: &str) -> Option<OccurrenceRole> {
    match label {
        "python.comprehension_formal_read.reference" => Some(OccurrenceRole::Reference),
        "python.comprehension_formal_value_read.reference" => Some(OccurrenceRole::Read),
        _ => None,
    }
}

/// Identify effects that need a function's written binding.
pub fn python_captured_binding_role(label: &str) -> Option<OccurrenceRole> {
    match label {
        "python.captured_local_read.reference" => Some(OccurrenceRole::Reference),
        "python.captured_local_value_read.reference" => Some(OccurrenceRole::Read),
        _ => python_captured_formal_role(label)
            .or_else(|| python_captured_callable_role(label))
            .or_else(|| python_import_annotation_role(label)),
    }
}

/// Identify lexical uses of a surrounding import in a nested function annotation.
pub fn python_import_annotation_role(label: &str) -> Option<OccurrenceRole> {
    match label {
        "python.import_annotation_read.reference" => Some(OccurrenceRole::Reference),
        "python.import_annotation_value_read.reference" => Some(OccurrenceRole::Read),
        _ => None,
    }
}

/// Identify effects of a written function-local callable.
pub fn python_captured_callable_role(label: &str) -> Option<OccurrenceRole> {
    match label {
        "python.captured_callable_read.reference" | LOCAL_CALLABLE_READ => {
            Some(OccurrenceRole::Reference)
        }
        "python.captured_callable_value_read.reference" | LOCAL_CALLABLE_VALUE_READ => {
            Some(OccurrenceRole::Read)
        }
        LOCAL_CALLABLE_CALL => Some(OccurrenceRole::CallSite),
        _ => comprehension_callable_role(label),
    }
}

fn comprehension_callable_role(label: &str) -> Option<OccurrenceRole> {
    match label {
        "python.comprehension_callable_read.reference" => Some(OccurrenceRole::Reference),
        "python.comprehension_callable_value_read.reference" => Some(OccurrenceRole::Read),
        "python.comprehension_local_callable.call" => Some(OccurrenceRole::CallSite),
        _ => None,
    }
}

/// Identify reads of a written module callable.
pub fn python_module_callable_role(label: &str) -> Option<OccurrenceRole> {
    match label {
        "python.module_callable_read.reference" => Some(OccurrenceRole::Reference),
        "python.module_callable_value_read.reference" => Some(OccurrenceRole::Read),
        _ => None,
    }
}

/// Identify source roles that require a native Python scope witness.
pub fn python_scope_binding_role(label: &str) -> Option<OccurrenceRole> {
    if label == CLASS_METHOD_CALL
        || python_is_generic_origin_call(label)
        || python_is_returned_function_call(label)
    {
        return Some(OccurrenceRole::CallSite);
    }
    python_scope_directive_role(label)
        .or_else(|| python_type_parameter_use_role(label))
        .or_else(|| python_captured_binding_role(label))
        .or_else(|| python_module_callable_role(label))
        .or_else(|| comprehension_binding_role(label))
        .or_else(|| function_local_binding_role(label))
        .or_else(|| module_context_binding_role(label))
        .or_else(|| python_receiver_field_role(label))
        .or_else(|| python_doctest_binding_role(label))
}

/// Identify calls whose written subscription preserves a plain generic class origin.
pub fn python_is_generic_origin_call(label: &str) -> bool {
    matches!(label, GENERIC_ORIGIN_CALL | DOCTEST_GENERIC_ORIGIN_CALL)
}

/// Identify calls whose factory has a unique written nested function as its result.
pub fn python_is_returned_function_call(label: &str) -> bool {
    matches!(
        label,
        RETURNED_FUNCTION_CALL | DOCTEST_RETURNED_FUNCTION_CALL | DECORATED_RETURNED_FUNCTION
    )
}

/// Read the bare receiver spelling from a certified generic subscription.
pub fn python_generic_origin_receiver(text: &str) -> Option<&str> {
    let (first, rest) = text.as_bytes().split_first()?;
    if !first.is_ascii_alphabetic() && *first != b'_' {
        return None;
    }
    let name_bytes = 1 + rest
        .iter()
        .take_while(|byte| byte.is_ascii_alphanumeric() || **byte == b'_')
        .count();
    let (name, arguments) = text.split_at(name_bytes);
    (arguments.trim_start().starts_with('[') && arguments.trim_end().ends_with(']')).then_some(name)
}

/// Identify effects with an exact definition in the same authored doctest namespace.
pub fn python_doctest_binding_role(label: &str) -> Option<OccurrenceRole> {
    match label {
        "python.doctest_reference.reference" | DOCTEST_NESTED_REFERENCE => {
            Some(OccurrenceRole::Reference)
        }
        "python.doctest_value_read.reference" | DOCTEST_NESTED_READ => Some(OccurrenceRole::Read),
        "python.doctest_write.reference" | DOCTEST_REPEATED_WRITE => Some(OccurrenceRole::Write),
        "python.doctest_local_callee.call" => Some(OccurrenceRole::CallSite),
        _ => python_doctest_formal_role(label),
    }
}

/// Identify reads of a written parameter inside an authored doctest function.
pub fn python_doctest_formal_role(label: &str) -> Option<OccurrenceRole> {
    match label {
        "python.doctest_nested_formal_reference.reference" => Some(OccurrenceRole::Reference),
        "python.doctest_nested_formal_read.reference" => Some(OccurrenceRole::Read),
        _ => None,
    }
}

/// Identify typed effects that need a written instance field in the same class.
pub fn python_receiver_field_role(label: &str) -> Option<OccurrenceRole> {
    match label {
        "python.receiver_field_reference.reference" => Some(OccurrenceRole::Reference),
        "python.receiver_field_read.reference" => Some(OccurrenceRole::Read),
        "python.receiver_field_write.reference" | RECEIVER_FIELD_INITIAL_WRITE => {
            Some(OccurrenceRole::Write)
        }
        _ => None,
    }
}

fn module_context_binding_role(label: &str) -> Option<OccurrenceRole> {
    match label {
        "python.module_context_read.reference"
        | "python.module_read.reference"
        | FROM_IMPORT_READ => Some(OccurrenceRole::Reference),
        "python.module_context_value_read.reference" | FROM_IMPORT_VALUE_READ => {
            Some(OccurrenceRole::Read)
        }
        "python.module_context_write.reference" => Some(OccurrenceRole::Write),
        _ => None,
    }
}

fn comprehension_binding_role(label: &str) -> Option<OccurrenceRole> {
    match label {
        "python.comprehension_read.reference" => Some(OccurrenceRole::Reference),
        "python.comprehension_value_read.reference" => Some(OccurrenceRole::Read),
        "python.comprehension_write.reference" => Some(OccurrenceRole::Write),
        _ => None,
    }
}

fn function_local_binding_role(label: &str) -> Option<OccurrenceRole> {
    match label {
        "python.local_iteration_read.reference" | ENCLOSING_ASSIGNMENT_REFERENCE => {
            Some(OccurrenceRole::Reference)
        }
        "python.local_iteration_value_read.reference" | ENCLOSING_ASSIGNMENT_READ => {
            Some(OccurrenceRole::Read)
        }
        "python.local_iteration_write.reference"
        | LOCAL_ASSIGNMENT_WRITE
        | REPEATED_INITIAL_WRITE
        | REPEATED_UPDATE
        | ENCLOSING_ASSIGNMENT_WRITE => Some(OccurrenceRole::Write),
        _ => None,
    }
}

/// Identify source roles that require a native Python scope binding witness.
pub fn python_scope_directive_role(label: &str) -> Option<OccurrenceRole> {
    match label {
        GLOBAL | NONLOCAL | UNKNOWN => Some(OccurrenceRole::Reference),
        "python.global_name_read.reference" | "python.nonlocal_name_read.reference" => {
            Some(OccurrenceRole::Read)
        }
        "python.global_name_write.reference" | "python.nonlocal_name_write.reference" => {
            Some(OccurrenceRole::Write)
        }
        _ => None,
    }
}

/// Identify parser labels that require a native lexical binding witness.
pub fn is_python_scope_directive(label: &str) -> bool {
    python_scope_directive_role(label).is_some()
}

/// Retain the witness without exposing it as a product signature.
pub fn is_python_scope_target_marker(fact: &SyntaxFact) -> bool {
    fact.kind() == SyntaxFactKind::Signature
        && matches!(
            fact.syntax_kind().as_str(),
            BEFORE
                | AFTER
                | GENERIC_ORIGIN_BEFORE
                | GENERIC_ORIGIN_AFTER
                | RETURNED_FUNCTION_BEFORE
                | RETURNED_FUNCTION_AFTER
                | DECORATOR_FACTORY_TARGET
        )
}

fn unique<K, V>(map: &mut HashMap<K, Option<V>>, key: K, value: V) -> Result<(), SinkError>
where
    K: std::cmp::Eq + std::hash::Hash,
{
    map.try_reserve(1)
        .map_err(|_| SinkError::AllocationFailed)?;
    map.entry(key)
        .and_modify(|previous| *previous = None)
        .or_insert(Some(value));
    Ok(())
}

fn owner<'fact>(
    ids: &HashMap<u64, &'fact SyntaxFact>,
    mut child: &'fact SyntaxFact,
    anonymous: bool,
    cancel: &Cancellation,
) -> Result<Option<&'fact SyntaxFact>, AdapterError> {
    while let Some(parent) = child.parent().and_then(|id| ids.get(&id).copied()) {
        cancel.check()?;
        if parent.depth() >= child.depth()
            || parent.span().file() != child.span().file()
            || parent.span().start_byte() > child.span().start_byte()
            || parent.span().end_byte() < child.span().end_byte()
        {
            return Ok(None);
        }
        if matches!(
            (parent.kind(), parent.syntax_kind().as_str()),
            (SyntaxFactKind::Module, "python.file.module")
                | (
                    SyntaxFactKind::Declaration,
                    "python.function.declaration" | "python.class.declaration"
                )
        ) || (anonymous
            && parent.kind() == SyntaxFactKind::Declaration
            && (crate::is_python_anonymous_scope(parent.syntax_kind().as_str())
                || parent.syntax_kind().as_str() == DOCTEST_FUNCTION))
        {
            return Ok(Some(parent));
        }
        child = parent;
    }
    Ok(None)
}

fn definition_span(marker: &SyntaxFact, use_span: SourceSpan) -> Option<SourceSpan> {
    let span = marker.span();
    let length = use_span.end_byte().checked_sub(use_span.start_byte())?;
    if matches!(marker.syntax_kind().as_str(), BEFORE | FROM_IMPORT_TARGET)
        && span.end_byte() == use_span.end_byte()
    {
        let end = span.start_byte().checked_add(length)?;
        return (end <= use_span.start_byte())
            .then(|| SourceSpan::new(span.file(), span.start_byte(), end).ok())
            .flatten();
    }
    if marker.syntax_kind().as_str() == AFTER && span.start_byte() == use_span.start_byte() {
        let start = span.end_byte().checked_sub(length)?;
        return (start >= use_span.end_byte())
            .then(|| SourceSpan::new(span.file(), start, span.end_byte()).ok())
            .flatten();
    }
    None
}

fn module_evaluation_owner<'fact>(
    ids: &HashMap<u64, &'fact SyntaxFact>,
    scopes: &HashMap<u64, Option<SourceSpan>>,
    mut current: Option<&'fact SyntaxFact>,
    site: SourceSpan,
    cancel: &Cancellation,
) -> Result<Option<u64>, AdapterError> {
    while let Some(scope) = current {
        if scope.kind() == SyntaxFactKind::Module {
            return Ok(Some(scope.local_id()));
        }
        let Some(Some(boundary)) = scopes.get(&scope.local_id()) else {
            return Ok(None);
        };
        let inside = boundary.file() == site.file()
            && boundary.start_byte() <= site.start_byte()
            && site.end_byte() <= boundary.end_byte();
        let comprehension = is_python_comprehension(scope.syntax_kind().as_str());
        // A comprehension's outer iterable, like a function's default, runs outside its scope.
        if inside != comprehension {
            return Ok(None);
        }
        current = owner(ids, scope, true, cancel)?;
    }
    Ok(None)
}

fn inside_function_body(
    boundaries: &HashMap<u64, Option<SourceSpan>>,
    reader: &SyntaxFact,
    site: SourceSpan,
) -> bool {
    boundaries
        .get(&reader.local_id())
        .and_then(Option::as_ref)
        .is_some_and(|body| {
            body.file() == site.file()
                && body.start_byte() <= site.start_byte()
                && site.end_byte() <= body.end_byte()
        })
}

/// Pair exact references with the declaration and its written name.
///
/// The caller supplies the current source for the preserved syntax facts. A
/// missing, conflicting or foreign witness leaves the reference unresolved.
///
/// # Errors
/// Returns cancellation, source-access or allocation failures.
pub fn python_scope_directive_targets<'src>(
    facts: &[SyntaxFact],
    text: impl Fn(SourceSpan) -> Result<&'src str, AdapterError>,
    cancel: &Cancellation,
) -> Result<PythonScopeTargets, AdapterError> {
    scope_targets(facts, text, false, cancel)
}

/// Pair native lexical witnesses with the written variable or type parameter.
///
/// # Errors
/// Returns cancellation, source-access or allocation failures.
pub fn python_scope_binding_targets<'src>(
    facts: &[SyntaxFact],
    text: impl Fn(SourceSpan) -> Result<&'src str, AdapterError>,
    cancel: &Cancellation,
) -> Result<PythonScopeTargets, AdapterError> {
    scope_targets(facts, text, true, cancel)
}

fn scope_targets<'src>(
    facts: &[SyntaxFact],
    text: impl Fn(SourceSpan) -> Result<&'src str, AdapterError>,
    expression_bindings: bool,
    cancel: &Cancellation,
) -> Result<PythonScopeTargets, AdapterError> {
    cancel.check()?;
    let has_function_bindings = expression_bindings
        && facts
            .iter()
            .any(|fact| function_local_binding_role(fact.syntax_kind().as_str()).is_some());
    let has_captured_bindings = expression_bindings
        && facts
            .iter()
            .any(|fact| python_captured_binding_role(fact.syntax_kind().as_str()).is_some());
    let has_module_callables = expression_bindings
        && facts
            .iter()
            .any(|fact| python_module_callable_role(fact.syntax_kind().as_str()).is_some());
    let has_generic_origins = expression_bindings
        && facts
            .iter()
            .any(|fact| python_is_generic_origin_call(fact.syntax_kind().as_str()));
    let has_returned_functions = expression_bindings
        && facts
            .iter()
            .any(|fact| python_is_returned_function_call(fact.syntax_kind().as_str()));
    let has_expression_bindings = has_function_bindings
        || (expression_bindings
            && facts.iter().any(|fact| {
                let label = fact.syntax_kind().as_str();
                comprehension_binding_role(label)
                    .or_else(|| comprehension_formal_role(label))
                    .or_else(|| comprehension_callable_role(label))
                    .is_some()
            }));
    let has_module_bindings = expression_bindings
        && facts
            .iter()
            .any(|fact| module_context_binding_role(fact.syntax_kind().as_str()).is_some());
    let has_receiver_fields = expression_bindings
        && facts
            .iter()
            .any(|fact| python_receiver_field_role(fact.syntax_kind().as_str()).is_some());
    let has_doctest_bindings = expression_bindings
        && facts
            .iter()
            .any(|fact| python_doctest_binding_role(fact.syntax_kind().as_str()).is_some());
    let has_doctest_formals = has_doctest_bindings
        && facts
            .iter()
            .any(|fact| python_doctest_formal_role(fact.syntax_kind().as_str()).is_some());
    let has_nested_doctest = has_doctest_bindings
        && facts.iter().any(|fact| {
            matches!(
                fact.syntax_kind().as_str(),
                DOCTEST_NESTED_REFERENCE | DOCTEST_NESTED_READ
            )
        });
    if !has_expression_bindings
        && !has_module_bindings
        && !has_receiver_fields
        && !has_doctest_bindings
        && !has_generic_origins
        && !has_returned_functions
        && !facts.iter().any(is_python_scope_target_marker)
    {
        return Ok(HashMap::new());
    }
    let scopes = if has_expression_bindings || has_nested_doctest {
        Some(crate::python_expression_scopes(facts, cancel)?)
    } else {
        None
    };
    let mut ids = HashMap::new();
    let mut markers = HashMap::<(FileId, u64, bool), Option<&SyntaxFact>>::new();
    let mut import_markers = HashMap::<(FileId, u64), Option<&SyntaxFact>>::new();
    let mut definitions = HashMap::new();
    let mut class_bases = HashMap::new();
    let mut class_methods = HashMap::new();
    let mut generic_origins = HashMap::new();
    let mut returned_functions = HashMap::new();
    let mut decorator_factories = HashMap::new();
    let mut evaluation_boundaries = Vec::new();
    ids.try_reserve(facts.len())
        .map_err(|_| SinkError::AllocationFailed)?;
    for fact in facts {
        cancel.check()?;
        if ids.insert(fact.local_id(), fact).is_some() {
            return Ok(HashMap::new());
        }
        let span = fact.span();
        if fact.kind() == SyntaxFactKind::Signature
            && matches!(fact.syntax_kind().as_str(), BEFORE | AFTER)
        {
            let before = fact.syntax_kind().as_str() == BEFORE;
            let endpoint = if before {
                span.end_byte()
            } else {
                span.start_byte()
            };
            unique(&mut markers, (span.file(), endpoint, before), fact)?;
        } else if has_module_bindings
            && fact.kind() == SyntaxFactKind::Signature
            && fact.syntax_kind().as_str() == FROM_IMPORT_TARGET
        {
            unique(&mut import_markers, (span.file(), span.end_byte()), fact)?;
        } else if fact.kind() == SyntaxFactKind::Occurrence
            && (fact.syntax_kind().as_str() == NAME
                || (expression_bindings
                    && matches!(
                        fact.syntax_kind().as_str(),
                        TYPE_PARAMETER_NAME
                            | ITERATION_NAME
                            | FUNCTION_ITERATION_NAME
                            | "python.local_variable_name.definition"
                            | MODULE_CONTEXT_NAME
                            | MODULE_ASSIGNMENT_NAME
                            | RECEIVER_FIELD_NAME
                            | RECEIVER_SLOT_NAME
                            | DOCTEST_NAME
                            | DOCTEST_PARAMETER_NAME
                    )))
        {
            unique(&mut definitions, span, fact)?;
        } else if has_module_callables
            && fact.kind() == SyntaxFactKind::Signature
            && fact.syntax_kind().as_str() == CLASS_METHOD_TARGET
        {
            unique(&mut class_methods, (span.file(), span.end_byte()), fact)?;
        } else if has_generic_origins
            && fact.kind() == SyntaxFactKind::Signature
            && matches!(
                fact.syntax_kind().as_str(),
                GENERIC_ORIGIN_BEFORE | GENERIC_ORIGIN_AFTER
            )
        {
            let before = fact.syntax_kind().as_str() == GENERIC_ORIGIN_BEFORE;
            let endpoint = if before {
                span.end_byte()
            } else {
                span.start_byte()
            };
            unique(&mut generic_origins, (span.file(), endpoint, before), fact)?;
        } else if has_returned_functions
            && fact.kind() == SyntaxFactKind::Signature
            && matches!(
                fact.syntax_kind().as_str(),
                RETURNED_FUNCTION_BEFORE | RETURNED_FUNCTION_AFTER
            )
        {
            let before = fact.syntax_kind().as_str() == RETURNED_FUNCTION_BEFORE;
            let endpoint = if before {
                span.end_byte()
            } else {
                span.start_byte()
            };
            unique(
                &mut returned_functions,
                (span.file(), endpoint, before),
                fact,
            )?;
        } else if has_returned_functions
            && fact.kind() == SyntaxFactKind::Signature
            && fact.syntax_kind().as_str() == DECORATOR_FACTORY_TARGET
        {
            unique(
                &mut decorator_factories,
                (span.file(), span.end_byte()),
                fact,
            )?;
        } else if has_module_callables
            && fact.kind() == SyntaxFactKind::Signature
            && fact.syntax_kind().as_str() == "python.class_base.signature"
        {
            unique(&mut class_bases, span, fact)?;
        } else if fact.kind() == SyntaxFactKind::Signature
            && ((has_function_bindings
                || has_module_bindings
                || has_captured_bindings
                || has_module_callables
                || has_receiver_fields
                || has_doctest_formals)
                && fact.syntax_kind().as_str() == "python.function_body.scope_type"
                || has_module_bindings
                    && matches!(
                        fact.syntax_kind().as_str(),
                        "python.class_body.scope_type"
                            | "python.lambda_body.scope_type"
                            | "python.first_comprehension_iterable.scope_type"
                    )
                || has_module_callables
                    && fact.syntax_kind().as_str() == "python.class_body.scope_type")
        {
            evaluation_boundaries
                .try_reserve(1)
                .map_err(|_| SinkError::AllocationFailed)?;
            evaluation_boundaries.push(fact);
        }
    }
    let mut named_bindings = HashMap::new();
    if has_captured_bindings
        || has_module_callables
        || has_generic_origins
        || has_returned_functions
    {
        for fact in facts {
            cancel.check()?;
            if fact.kind() == SyntaxFactKind::Occurrence
                && fact.syntax_kind().as_str() == IDENTIFIER_DEFINITION
                && fact
                    .parent()
                    .and_then(|id| ids.get(&id))
                    .is_some_and(|parent| {
                        matches!(
                            parent.syntax_kind().as_str(),
                            FORMAL | "python.function.declaration" | "python.class.declaration"
                        )
                    })
            {
                unique(&mut named_bindings, fact.span(), fact)?;
            }
        }
    }
    let mut boundaries_by_scope = HashMap::new();
    for boundary in evaluation_boundaries {
        cancel.check()?;
        // A body containing one nested declaration shares its start with that declaration.
        let mut scope = owner(&ids, boundary, true, cancel)?;
        while let Some(nested) =
            scope.filter(|scope| scope.span().start_byte() == boundary.span().start_byte())
        {
            scope = owner(&ids, nested, true, cancel)?;
        }
        if let Some(scope) = scope
            && match (
                boundary.syntax_kind().as_str(),
                scope.syntax_kind().as_str(),
            ) {
                ("python.function_body.scope_type", "python.function.declaration")
                | ("python.function_body.scope_type", DOCTEST_FUNCTION)
                | ("python.class_body.scope_type", "python.class.declaration")
                | ("python.lambda_body.scope_type", "python.lambda.declaration") => true,
                ("python.first_comprehension_iterable.scope_type", label) => {
                    is_python_comprehension(label)
                }
                _ => false,
            }
        {
            unique(&mut boundaries_by_scope, scope.local_id(), boundary.span())?;
        }
    }
    let mut targets = HashMap::new();
    for fact in facts {
        cancel.check()?;
        let label = fact.syntax_kind().as_str();
        let type_use = expression_bindings
            .then(|| python_type_parameter_use_role(label))
            .flatten();
        let captured = has_captured_bindings
            .then(|| python_captured_binding_role(label))
            .flatten();
        let module_callable = has_module_callables
            .then(|| python_module_callable_role(label))
            .flatten();
        let comprehension = scopes
            .as_ref()
            .and_then(|_| comprehension_binding_role(label));
        let function_binding = scopes
            .as_ref()
            .and_then(|_| function_local_binding_role(label));
        let module_binding = has_module_bindings
            .then(|| module_context_binding_role(label))
            .flatten();
        let receiver_field = has_receiver_fields
            .then(|| python_receiver_field_role(label))
            .flatten();
        let doctest = has_doctest_bindings
            .then(|| python_doctest_binding_role(label))
            .flatten();
        let Some(role) = type_use
            .or(captured)
            .or(module_callable)
            .or(comprehension)
            .or(function_binding)
            .or(module_binding)
            .or(receiver_field)
            .or(doctest)
            .or_else(|| python_scope_directive_role(label))
        else {
            continue;
        };
        if fact.kind() != SyntaxFactKind::Occurrence || label == UNKNOWN {
            continue;
        }
        let span = fact.span();
        let from_import = matches!(label, FROM_IMPORT_READ | FROM_IMPORT_VALUE_READ);
        let module_update =
            module_binding == Some(OccurrenceRole::Write) && !definitions.contains_key(&span);
        let binding = if label == RECEIVER_FIELD_INITIAL_WRITE
            || (doctest == Some(OccurrenceRole::Write) && label != DOCTEST_REPEATED_WRITE)
            || (!module_update
                && label != REPEATED_UPDATE
                && comprehension.or(function_binding).or(module_binding)
                    == Some(OccurrenceRole::Write))
        {
            span
        } else if from_import {
            let Some(Some(marker)) = import_markers.get(&(span.file(), span.end_byte())) else {
                continue;
            };
            let Some(binding) = definition_span(marker, span) else {
                continue;
            };
            binding
        } else {
            let before = markers.get(&(span.file(), span.end_byte(), true));
            let after = markers.get(&(span.file(), span.start_byte(), false));
            let marker = match (before, after) {
                (Some(Some(marker)), None) | (None, Some(Some(marker))) => *marker,
                _ => continue,
            };
            let Some(binding) = definition_span(marker, span) else {
                continue;
            };
            if (module_update || matches!(label, REPEATED_UPDATE | DOCTEST_REPEATED_WRITE))
                && binding.end_byte() > span.start_byte()
            {
                continue;
            }
            binding
        };
        let formal = captured.is_some() && python_captured_formal_role(label).is_some();
        let callable = module_callable.is_some()
            || (captured.is_some() && python_captured_callable_role(label).is_some());
        let names = if formal || callable {
            &named_bindings
        } else {
            &definitions
        };
        let Some(Some(name)) = names.get(&binding) else {
            continue;
        };
        let Some(declaration) = name.parent().and_then(|id| ids.get(&id).copied()) else {
            continue;
        };
        let var = declaration.span();
        let enclosing_assignment = matches!(
            label,
            ENCLOSING_ASSIGNMENT_WRITE | ENCLOSING_ASSIGNMENT_REFERENCE | ENCLOSING_ASSIGNMENT_READ
        );
        let doctest_formal = doctest.is_some() && python_doctest_formal_role(label).is_some();
        let (expected_declaration, expected_name) = if doctest_formal {
            (DOCTEST_PARAMETER, DOCTEST_PARAMETER_NAME)
        } else if doctest.is_some() {
            let declaration_kind = declaration.syntax_kind().as_str();
            if !matches!(declaration_kind, DOCTEST_FUNCTION | DOCTEST_VARIABLE)
                || role == OccurrenceRole::CallSite && declaration_kind != DOCTEST_FUNCTION
                || role == OccurrenceRole::Write && declaration_kind != DOCTEST_VARIABLE
            {
                continue;
            }
            (declaration_kind, DOCTEST_NAME)
        } else if type_use.is_some() {
            (TYPE_PARAMETER, TYPE_PARAMETER_NAME)
        } else if formal {
            (FORMAL, IDENTIFIER_DEFINITION)
        } else if callable {
            let declaration_kind = declaration.syntax_kind().as_str();
            if !matches!(
                declaration_kind,
                "python.function.declaration" | "python.class.declaration"
            ) {
                continue;
            }
            (declaration_kind, IDENTIFIER_DEFINITION)
        } else if captured.is_some() {
            (
                if declaration.syntax_kind().as_str()
                    == "python.enclosing_assignment_variable.declaration"
                {
                    "python.enclosing_assignment_variable.declaration"
                } else {
                    "python.local_variable.declaration"
                },
                "python.local_variable_name.definition",
            )
        } else if comprehension.is_some() {
            (ITERATION_VARIABLE, ITERATION_NAME)
        } else if matches!(label, REPEATED_INITIAL_WRITE | REPEATED_UPDATE) {
            (
                "python.rebound_local_variable.declaration",
                "python.local_variable_name.definition",
            )
        } else if label == LOCAL_ASSIGNMENT_WRITE || enclosing_assignment {
            (
                if enclosing_assignment {
                    "python.enclosing_assignment_variable.declaration"
                } else {
                    "python.local_variable.declaration"
                },
                "python.local_variable_name.definition",
            )
        } else if function_binding.is_some() {
            (FUNCTION_ITERATION_VARIABLE, FUNCTION_ITERATION_NAME)
        } else if receiver_field.is_some() {
            if declaration.syntax_kind().as_str() == RECEIVER_SLOT_FIELD {
                (RECEIVER_SLOT_FIELD, RECEIVER_SLOT_NAME)
            } else {
                (RECEIVER_FIELD, RECEIVER_FIELD_NAME)
            }
        } else if module_binding.is_some() {
            match name.syntax_kind().as_str() {
                MODULE_ASSIGNMENT_NAME => (MODULE_ASSIGNMENT_DECLARATION, MODULE_ASSIGNMENT_NAME),
                NAME => (VARIABLE, NAME),
                _ => (MODULE_CONTEXT_DECLARATION, MODULE_CONTEXT_NAME),
            }
        } else {
            (VARIABLE, NAME)
        };
        if declaration.kind() != SyntaxFactKind::Declaration
            || declaration.syntax_kind().as_str() != expected_declaration
            || name.syntax_kind().as_str() != expected_name
            || var.file() != binding.file()
            || var.start_byte() > binding.start_byte()
            || (!formal
                && !callable
                && expected_declaration != DOCTEST_FUNCTION
                && var.start_byte() != binding.start_byte())
            || var.end_byte() < binding.end_byte()
        {
            continue;
        }
        let spelling = text(span)?.as_bytes();
        if !spelling
            .first()
            .is_some_and(|c| c.is_ascii_alphabetic() || *c == b'_')
            || !spelling
                .iter()
                .all(|c| c.is_ascii_alphanumeric() || *c == b'_')
            || spelling != text(binding)?.as_bytes()
        {
            continue;
        }
        let comprehension_formal = formal && comprehension_formal_role(label).is_some();
        let comprehension_callable = callable && comprehension_callable_role(label).is_some();
        let anonymous = comprehension.is_some()
            || function_binding.is_some()
            || module_binding.is_some()
            || doctest.is_some()
            || comprehension_formal
            || comprehension_callable;
        let Some(destination) = owner(&ids, declaration, anonymous, cancel)? else {
            continue;
        };
        let mut current = owner(&ids, fact, anonymous, cancel)?;
        if comprehension_formal || comprehension_callable {
            let mut reader = scopes
                .as_ref()
                .and_then(|scopes| scopes.evaluation_owner(current.map(SyntaxFact::local_id), span))
                .and_then(|id| ids.get(&id).copied())
                .filter(|scope| is_python_comprehension(scope.syntax_kind().as_str()));
            while let Some(scope) =
                reader.filter(|scope| is_python_comprehension(scope.syntax_kind().as_str()))
            {
                reader = owner(&ids, scope, true, cancel)?;
            }
            if reader.is_some_and(|scope| scope.local_id() == destination.local_id())
                && destination.syntax_kind().as_str() == "python.function.declaration"
                && inside_function_body(&boundaries_by_scope, destination, span)
                && (!comprehension_callable
                    || inside_function_body(&boundaries_by_scope, destination, binding))
                && (role != OccurrenceRole::CallSite
                    || declaration.span().end_byte() <= span.start_byte())
            {
                unique(
                    &mut targets,
                    (span, role),
                    (declaration.local_id(), name.local_id()),
                )?;
            }
            continue;
        }
        if doctest.is_some() {
            if doctest_formal {
                if destination.syntax_kind().as_str() == DOCTEST_FUNCTION
                    && current.is_some_and(|reader| reader.local_id() == destination.local_id())
                    && inside_function_body(&boundaries_by_scope, destination, span)
                {
                    unique(
                        &mut targets,
                        (span, role),
                        (declaration.local_id(), name.local_id()),
                    )?;
                }
                continue;
            }
            if destination.syntax_kind().as_str() != DOCTEST_NAMESPACE {
                continue;
            }
            let evaluated = match scopes.as_ref() {
                Some(scopes) => scopes
                    .evaluation_owner(current.map(SyntaxFact::local_id), span)
                    .and_then(|id| ids.get(&id).copied()),
                None => current,
            };
            let valid = if matches!(label, DOCTEST_NESTED_REFERENCE | DOCTEST_NESTED_READ) {
                let mut enclosing = evaluated
                    .filter(|reader| is_python_comprehension(reader.syntax_kind().as_str()));
                while let Some(scope) =
                    enclosing.filter(|scope| is_python_comprehension(scope.syntax_kind().as_str()))
                {
                    enclosing = owner(&ids, scope, true, cancel)?;
                }
                enclosing.is_some_and(|scope| scope.local_id() == destination.local_id())
            } else {
                evaluated.is_some_and(|reader| reader.local_id() == destination.local_id())
            };
            if valid {
                unique(
                    &mut targets,
                    (span, role),
                    (declaration.local_id(), name.local_id()),
                )?;
            }
            continue;
        }
        if receiver_field.is_some() {
            let Some(reader) = current
                .filter(|scope| scope.syntax_kind().as_str() == "python.function.declaration")
            else {
                continue;
            };
            if !inside_function_body(&boundaries_by_scope, reader, span) {
                continue;
            }
            let class = if expected_declaration == RECEIVER_SLOT_FIELD {
                Some(destination)
            } else if destination.syntax_kind().as_str() == "python.function.declaration"
                && inside_function_body(&boundaries_by_scope, destination, binding)
            {
                owner(&ids, destination, false, cancel)?
            } else {
                None
            }
            .filter(|class| class.syntax_kind().as_str() == "python.class.declaration");
            if let Some(class) = class
                && owner(&ids, reader, false, cancel)?
                    .is_some_and(|parent| parent.local_id() == class.local_id())
            {
                unique(
                    &mut targets,
                    (span, role),
                    (declaration.local_id(), name.local_id()),
                )?;
            }
            continue;
        }
        if module_callable.is_some() {
            if destination.kind() != SyntaxFactKind::Module {
                continue;
            }
            let exact_reader = match current {
                Some(reader) if reader.local_id() == destination.local_id() => {
                    declaration.span().end_byte() <= span.start_byte()
                }
                Some(reader) if reader.syntax_kind().as_str() == "python.function.declaration" => {
                    let mut enclosing = owner(&ids, reader, false, cancel)?;
                    while let Some(scope) = enclosing.filter(|scope| {
                        matches!(
                            scope.syntax_kind().as_str(),
                            "python.function.declaration" | "python.class.declaration"
                        )
                    }) {
                        enclosing = owner(&ids, scope, false, cancel)?;
                    }
                    inside_function_body(&boundaries_by_scope, reader, span)
                        && enclosing
                            .is_some_and(|parent| parent.local_id() == destination.local_id())
                }
                Some(reader) if reader.syntax_kind().as_str() == "python.class.declaration" => {
                    if let Some(Some(base)) = class_bases.get(&span) {
                        declaration.span().end_byte() <= span.start_byte()
                            && owner(&ids, base, false, cancel)?
                                .is_some_and(|parent| parent.local_id() == reader.local_id())
                            && module_evaluation_owner(
                                &ids,
                                &boundaries_by_scope,
                                current,
                                span,
                                cancel,
                            )? == Some(destination.local_id())
                    } else {
                        false
                    }
                }
                _ => false,
            };
            if exact_reader {
                unique(
                    &mut targets,
                    (span, role),
                    (declaration.local_id(), name.local_id()),
                )?;
            }
            continue;
        }
        if from_import {
            if expected_declaration == MODULE_CONTEXT_DECLARATION
                && destination.kind() == SyntaxFactKind::Module
                && current.is_some()
            {
                unique(
                    &mut targets,
                    (span, role),
                    (declaration.local_id(), name.local_id()),
                )?;
            }
            continue;
        }
        if module_binding.is_some() {
            if destination.kind() == SyntaxFactKind::Module
                && module_evaluation_owner(&ids, &boundaries_by_scope, current, span, cancel)?
                    == Some(destination.local_id())
            {
                unique(
                    &mut targets,
                    (span, role),
                    (declaration.local_id(), name.local_id()),
                )?;
            }
            continue;
        }
        if let Some(scopes) = scopes.as_ref().filter(|_| anonymous) {
            let authored_owner = current.map(SyntaxFact::local_id);
            let destination_id = if enclosing_assignment {
                let author = destination.local_id();
                if scopes.evaluation_owner(authored_owner, span) != Some(author) {
                    continue;
                }
                let Some(binding_owner) = scopes.comprehension_binding_owner(author, binding)
                else {
                    continue;
                };
                binding_owner
            } else {
                destination.local_id()
            };
            let valid_destination = if comprehension.is_some() {
                scopes.is_comprehension(destination_id)
                    && scopes.evaluation_owner(Some(destination_id), binding)
                        == Some(destination_id)
            } else {
                boundaries_by_scope
                    .get(&destination_id)
                    .and_then(Option::as_ref)
                    .is_some_and(|body| {
                        [binding, span].into_iter().all(|site| {
                            body.file() == site.file()
                                && body.start_byte() <= site.start_byte()
                                && site.end_byte() <= body.end_byte()
                        })
                    })
            };
            if valid_destination
                && (enclosing_assignment
                    || scopes.evaluation_owner(authored_owner, span) == Some(destination_id))
            {
                unique(
                    &mut targets,
                    (span, role),
                    (declaration.local_id(), name.local_id()),
                )?;
            }
            continue;
        }
        let mut valid = false;
        if captured.is_some() {
            let Some(reader) = current
                .filter(|scope| scope.syntax_kind().as_str() == "python.function.declaration")
            else {
                continue;
            };
            if destination.syntax_kind().as_str() != "python.function.declaration" {
                continue;
            }
            if matches!(
                label,
                LOCAL_CALLABLE_READ | LOCAL_CALLABLE_VALUE_READ | LOCAL_CALLABLE_CALL
            ) {
                if reader.local_id() == destination.local_id()
                    && inside_function_body(&boundaries_by_scope, reader, span)
                    && inside_function_body(&boundaries_by_scope, reader, binding)
                    && (role != OccurrenceRole::CallSite
                        || declaration.span().end_byte() <= span.start_byte())
                {
                    unique(
                        &mut targets,
                        (span, role),
                        (declaration.local_id(), name.local_id()),
                    )?;
                }
                continue;
            }
            let parent = owner(&ids, reader, false, cancel)?;
            if python_import_annotation_role(label).is_some() {
                if inside_function_body(&boundaries_by_scope, reader, span)
                    || !boundaries_by_scope
                        .get(&reader.local_id())
                        .is_some_and(Option::is_some)
                    || parent.is_none_or(|parent| parent.local_id() != destination.local_id())
                    || !inside_function_body(&boundaries_by_scope, destination, span)
                    || binding.end_byte() > span.start_byte()
                {
                    continue;
                }
            } else if !inside_function_body(&boundaries_by_scope, reader, span) {
                continue;
            }
            current = parent;
        } else if type_use.is_some() {
            if destination.kind() != SyntaxFactKind::Declaration {
                continue;
            }
        } else if label.starts_with("python.nonlocal_") {
            if destination.syntax_kind().as_str() != "python.function.declaration" {
                continue;
            }
            current = if let Some(scope) = current {
                owner(&ids, scope, false, cancel)?
            } else {
                None
            };
        } else if destination.kind() != SyntaxFactKind::Module {
            continue;
        }
        while let Some(scope) = current {
            cancel.check()?;
            if scope.local_id() == destination.local_id() {
                valid = true;
                break;
            }
            current = owner(&ids, scope, false, cancel)?;
        }
        if valid {
            unique(
                &mut targets,
                (span, role),
                (declaration.local_id(), name.local_id()),
            )?;
        }
    }
    if !generic_origins.is_empty() {
        for call in facts.iter().filter(|fact| {
            fact.kind() == SyntaxFactKind::Occurrence
                && python_is_generic_origin_call(fact.syntax_kind().as_str())
        }) {
            cancel.check()?;
            let span = call.span();
            let Some(receiver) = python_generic_origin_receiver(text(span)?) else {
                continue;
            };
            let width = u64::try_from(receiver.len()).map_err(|_| SinkError::AllocationFailed)?;
            let before = generic_origins.get(&(span.file(), span.end_byte(), true));
            let after = generic_origins.get(&(span.file(), span.start_byte(), false));
            let original = match (before, after) {
                (Some(Some(marker)), None) => {
                    let start = marker.span().start_byte();
                    start
                        .checked_add(width)
                        .filter(|end| *end <= span.start_byte())
                        .map(|end| (start, end))
                }
                (None, Some(Some(marker)))
                    if call.syntax_kind().as_str() == DOCTEST_GENERIC_ORIGIN_CALL =>
                {
                    let end = marker.span().end_byte();
                    end.checked_sub(width)
                        .filter(|start| *start >= span.end_byte())
                        .map(|start| (start, end))
                }
                _ => None,
            };
            let Some(binding) =
                original.and_then(|(start, end)| SourceSpan::new(span.file(), start, end).ok())
            else {
                continue;
            };
            if text(binding)? != receiver {
                continue;
            }
            let Some(Some(name)) = named_bindings.get(&binding) else {
                continue;
            };
            let Some(class) = name.parent().and_then(|id| ids.get(&id)).filter(|class| {
                class.kind() == SyntaxFactKind::Declaration
                    && class.syntax_kind().as_str() == "python.class.declaration"
            }) else {
                continue;
            };
            if owner(&ids, class, false, cancel)?
                .is_some_and(|module| module.kind() == SyntaxFactKind::Module)
            {
                unique(
                    &mut targets,
                    (span, OccurrenceRole::CallSite),
                    (class.local_id(), name.local_id()),
                )?;
            }
        }
    }
    if !returned_functions.is_empty() {
        let mut endpoints = HashMap::new();
        let mut functions = HashMap::new();
        for name in named_bindings.values().flatten() {
            cancel.check()?;
            let Some(function) = name
                .parent()
                .and_then(|id| ids.get(&id))
                .filter(|function| {
                    function.kind() == SyntaxFactKind::Declaration
                        && function.syntax_kind().as_str() == "python.function.declaration"
                })
            else {
                continue;
            };
            let span = name.span();
            unique(
                &mut endpoints,
                (span.file(), span.start_byte(), true),
                *name,
            )?;
            unique(&mut endpoints, (span.file(), span.end_byte(), false), *name)?;
            unique(&mut functions, function.local_id(), *name)?;
        }
        for call in facts.iter().filter(|fact| {
            fact.kind() == SyntaxFactKind::Occurrence
                && python_is_returned_function_call(fact.syntax_kind().as_str())
        }) {
            cancel.check()?;
            let span = call.span();
            let before = returned_functions.get(&(span.file(), span.end_byte(), true));
            let after = returned_functions.get(&(span.file(), span.start_byte(), false));
            let endpoint = match (before, after) {
                (Some(Some(marker)), None) if marker.span().start_byte() < span.start_byte() => {
                    (span.file(), marker.span().start_byte(), true)
                }
                (None, Some(Some(marker))) if span.end_byte() < marker.span().end_byte() => {
                    (span.file(), marker.span().end_byte(), false)
                }
                _ => continue,
            };
            let Some(Some(name)) = endpoints.get(&endpoint) else {
                continue;
            };
            if name.span().start_byte() < span.end_byte()
                && span.start_byte() < name.span().end_byte()
            {
                continue;
            }
            let Some(nested) = name.parent().and_then(|id| ids.get(&id)) else {
                continue;
            };
            let Some(factory) = owner(&ids, nested, false, cancel)? else {
                continue;
            };
            let Some(Some(factory_name)) = functions.get(&factory.local_id()) else {
                continue;
            };
            let factory_spelling = text(factory_name.span())?;
            let matches_factory = if call.syntax_kind().as_str() == DECORATED_RETURNED_FUNCTION {
                let Some(Some(marker)) = decorator_factories.get(&(span.file(), span.end_byte()))
                else {
                    continue;
                };
                let Some(Some((declared, written))) = targets.get(&(span, OccurrenceRole::Read))
                else {
                    continue;
                };
                let (Some(decorated), Some(original_name)) = (ids.get(declared), ids.get(written))
                else {
                    continue;
                };
                let Ok(decorator) = SourceSpan::new(
                    span.file(),
                    marker.span().start_byte(),
                    decorated.span().start_byte(),
                ) else {
                    continue;
                };
                decorated.syntax_kind().as_str() == "python.function.declaration"
                    && decorated.span().file() == span.file()
                    && text(original_name.span())? == text(span)?
                    && text(decorator)?.trim_end() == factory_spelling
            } else {
                text(span)?
                    .split_once('(')
                    .is_some_and(|(head, _)| head.trim_end() == factory_spelling)
            };
            if matches_factory
                && owner(&ids, factory, false, cancel)?
                    .is_some_and(|module| module.kind() == SyntaxFactKind::Module)
            {
                unique(
                    &mut targets,
                    (span, OccurrenceRole::CallSite),
                    (nested.local_id(), name.local_id()),
                )?;
            }
        }
    }
    if !class_methods.is_empty() {
        for call in facts.iter().filter(|fact| {
            fact.kind() == SyntaxFactKind::Occurrence
                && fact.syntax_kind().as_str() == CLASS_METHOD_CALL
        }) {
            cancel.check()?;
            let call_span = call.span();
            let file = call_span.file();
            let Some(Some(marker)) = class_methods.get(&(file, call_span.end_byte())) else {
                continue;
            };
            let Some((receiver_text, method_text)) = text(call_span)?.split_once('.') else {
                continue;
            };
            let receiver = receiver_text.trim_end();
            let member = method_text.trim_start();
            if ![receiver, member].into_iter().all(|spelling| {
                spelling
                    .as_bytes()
                    .split_first()
                    .is_some_and(|(first, rest)| {
                        (first.is_ascii_alphabetic() || *first == b'_')
                            && rest
                                .iter()
                                .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
                    })
            }) {
                continue;
            }
            let Some(receiver_end) = u64::try_from(receiver.len())
                .ok()
                .and_then(|width| call_span.start_byte().checked_add(width))
            else {
                continue;
            };
            let Some(method_end) = u64::try_from(member.len())
                .ok()
                .and_then(|width| marker.span().start_byte().checked_add(width))
            else {
                continue;
            };
            let (Ok(receiver_span), Ok(method_name_span)) = (
                SourceSpan::new(file, call_span.start_byte(), receiver_end),
                SourceSpan::new(file, marker.span().start_byte(), method_end),
            ) else {
                continue;
            };
            let Some(Some((class_id, _))) = targets.get(&(receiver_span, OccurrenceRole::Read))
            else {
                continue;
            };
            let Some(class) = ids.get(class_id).filter(|class| {
                class.syntax_kind().as_str() == "python.class.declaration"
                    && class.span().end_byte() <= call_span.start_byte()
            }) else {
                continue;
            };
            let Some(Some(method_name)) = named_bindings.get(&method_name_span) else {
                continue;
            };
            let Some(method) = method_name
                .parent()
                .and_then(|id| ids.get(&id))
                .filter(|method| {
                    method.syntax_kind().as_str() == "python.function.declaration"
                        && method.span().start_byte() < method_name_span.start_byte()
                        && method.span().end_byte() <= class.span().end_byte()
                })
            else {
                continue;
            };
            if text(method_name_span)? != member
                || owner(&ids, method, false, cancel)?
                    .is_none_or(|parent| parent.local_id() != class.local_id())
            {
                continue;
            }
            unique(
                &mut targets,
                (call_span, OccurrenceRole::CallSite),
                (method.local_id(), method_name.local_id()),
            )?;
        }
    }
    let mut resolved = HashMap::new();
    resolved
        .try_reserve(targets.len())
        .map_err(|_| SinkError::AllocationFailed)?;
    for (span, target) in targets {
        cancel.check()?;
        if let Some(target) = target {
            resolved.insert(span, target);
        }
    }
    Ok(resolved)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SyntaxKindLabel;

    fn span(start: u64, end: u64) -> SourceSpan {
        SourceSpan::new(FileId::from_bytes([7; 20]), start, end).unwrap()
    }

    fn fixture_text(source: &str, span: SourceSpan) -> &str {
        let start = usize::try_from(span.start_byte()).unwrap();
        let end = usize::try_from(span.end_byte()).unwrap();
        source.get(start..end).unwrap()
    }

    fn fact(
        id: u64,
        parent: Option<(u64, usize)>,
        kind: SyntaxFactKind,
        range: SourceSpan,
        label: &str,
    ) -> SyntaxFact {
        SyntaxFact::new(
            id,
            parent.map(|(id, _)| id),
            kind,
            range,
            parent.map_or(0, |(_, depth)| depth + 1),
            SyntaxKindLabel::new(label).unwrap(),
        )
    }

    #[test]
    fn python_scope_markers_require_unique_current_written_names_and_owners() {
        use SyntaxFactKind::{Declaration, Module, Occurrence, Signature};

        let source = "x = 0\ndef use():\n    global x\n";
        let name = span(0, 1);
        let reference_start = source.rfind('x').unwrap() as u64;
        let reference = span(reference_start, reference_start + 1);
        let full = span(0, source.len() as u64);
        let facts = vec![
            fact(9, None, Module, full, "python.file.module"),
            fact(2, Some((9, 0)), Declaration, span(0, 5), VARIABLE),
            fact(3, Some((2, 1)), Occurrence, name, NAME),
            fact(
                4,
                Some((9, 0)),
                Declaration,
                span(6, full.end_byte()),
                "python.function.declaration",
            ),
            fact(5, Some((4, 1)), Occurrence, reference, GLOBAL),
            fact(
                6,
                Some((9, 0)),
                Signature,
                span(0, reference.end_byte()),
                BEFORE,
            ),
        ];
        let compare = |facts: &[SyntaxFact], text: &str| {
            python_scope_directive_targets(
                facts,
                |at| Ok(fixture_text(text, at)),
                &Cancellation::new(),
            )
            .unwrap()
        };
        assert_eq!(
            compare(&facts, source),
            HashMap::from([((reference, OccurrenceRole::Reference), (2, 3))])
        );
        assert!(compare(&facts, "y = 0\ndef use():\n    global x\n").is_empty());
        assert!(compare(&facts[..5], source).is_empty());
        let mut duplicate = facts.clone();
        duplicate.push(fact(
            7,
            Some((9, 0)),
            Signature,
            span(0, reference.end_byte()),
            BEFORE,
        ));
        assert!(compare(&duplicate, source).is_empty());
        let mut wrong_owner = facts;
        wrong_owner[4] = fact(5, Some((4, 1)), Occurrence, reference, NONLOCAL);
        assert!(compare(&wrong_owner, source).is_empty());
    }

    #[test]
    fn python_function_iteration_scope_rejects_header_and_sibling_claims() {
        use SyntaxFactKind::{Declaration, Module, Occurrence, Signature};

        let source = "def run(arg=slot):\n    for slot in arg:\n        use(slot)\ndef sibling():\n    return slot\n";
        let sibling = source.find("def sibling").unwrap() as u64;
        let body_start = source.find("for slot").unwrap() as u64;
        let [header, binding, body_read, sibling_read] = source
            .match_indices("slot")
            .map(|(start, name)| span(start as u64, (start + name.len()) as u64))
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        let full = span(0, source.len() as u64);
        let facts = [
            fact(1, None, Module, full, "python.file.module"),
            fact(
                2,
                Some((1, 0)),
                Declaration,
                span(0, sibling),
                "python.function.declaration",
            ),
            fact(
                3,
                Some((2, 1)),
                Signature,
                span(body_start, sibling),
                "python.function_body.scope_type",
            ),
            fact(
                4,
                Some((2, 1)),
                Declaration,
                binding,
                FUNCTION_ITERATION_VARIABLE,
            ),
            fact(
                5,
                Some((4, 2)),
                Occurrence,
                binding,
                FUNCTION_ITERATION_NAME,
            ),
            fact(
                6,
                Some((4, 2)),
                Occurrence,
                binding,
                "python.local_iteration_write.reference",
            ),
            fact(
                7,
                Some((2, 1)),
                Occurrence,
                body_read,
                "python.local_iteration_read.reference",
            ),
            fact(
                8,
                Some((2, 1)),
                Occurrence,
                header,
                "python.local_iteration_read.reference",
            ),
            fact(
                9,
                Some((1, 0)),
                Declaration,
                span(sibling, full.end_byte()),
                "python.function.declaration",
            ),
            fact(
                10,
                Some((9, 1)),
                Occurrence,
                sibling_read,
                "python.local_iteration_read.reference",
            ),
            fact(
                11,
                Some((2, 1)),
                Signature,
                span(binding.start_byte(), body_read.end_byte()),
                BEFORE,
            ),
            fact(
                12,
                Some((2, 1)),
                Signature,
                span(header.start_byte(), binding.end_byte()),
                AFTER,
            ),
            fact(
                13,
                Some((1, 0)),
                Signature,
                span(binding.start_byte(), sibling_read.end_byte()),
                BEFORE,
            ),
        ];
        let checked = python_scope_binding_targets(
            &facts,
            |at| Ok(fixture_text(source, at)),
            &Cancellation::new(),
        )
        .unwrap();
        assert_eq!(
            checked,
            HashMap::from([
                ((binding, OccurrenceRole::Write), (4, 5)),
                ((body_read, OccurrenceRole::Reference), (4, 5)),
            ])
        );
    }

    #[test]
    fn python_comprehension_witness_cannot_capture_an_outer_iterable_or_sibling_scope() {
        use SyntaxFactKind::{Declaration, Module, Occurrence, Signature};

        let source = "[x for x in x]; [x for x in []]";
        let split = source.rfind("[x").unwrap() as u64;
        let iterable = source.rfind("[]").unwrap() as u64;
        let body = span(1, 2);
        let binder = span(7, 8);
        let first_iterable = span(12, 13);
        let sibling_body = span(split + 1, split + 2);
        let full = span(0, source.len() as u64);
        let facts = [
            fact(1, None, Module, full, "python.file.module"),
            fact(
                2,
                Some((1, 0)),
                Declaration,
                span(0, 14),
                "python.list_comprehension.declaration",
            ),
            fact(
                3,
                Some((2, 1)),
                Signature,
                first_iterable,
                "python.first_comprehension_iterable.scope_type",
            ),
            fact(4, Some((2, 1)), Declaration, binder, ITERATION_VARIABLE),
            fact(5, Some((4, 2)), Occurrence, binder, ITERATION_NAME),
            fact(
                6,
                Some((4, 2)),
                Occurrence,
                binder,
                "python.comprehension_write.reference",
            ),
            fact(
                7,
                Some((2, 1)),
                Occurrence,
                body,
                "python.comprehension_read.reference",
            ),
            fact(
                8,
                Some((2, 1)),
                Occurrence,
                body,
                "python.comprehension_value_read.reference",
            ),
            fact(
                9,
                Some((2, 1)),
                Occurrence,
                first_iterable,
                "python.comprehension_read.reference",
            ),
            fact(
                10,
                Some((1, 0)),
                Declaration,
                span(split, full.end_byte()),
                "python.list_comprehension.declaration",
            ),
            fact(
                11,
                Some((10, 1)),
                Signature,
                span(iterable, iterable + 2),
                "python.first_comprehension_iterable.scope_type",
            ),
            fact(
                12,
                Some((10, 1)),
                Occurrence,
                sibling_body,
                "python.comprehension_value_read.reference",
            ),
            fact(
                13,
                Some((2, 1)),
                Signature,
                span(body.start_byte(), binder.end_byte()),
                AFTER,
            ),
            fact(
                14,
                Some((2, 1)),
                Signature,
                span(binder.start_byte(), first_iterable.end_byte()),
                BEFORE,
            ),
            fact(
                15,
                Some((1, 0)),
                Signature,
                span(binder.start_byte(), sibling_body.end_byte()),
                BEFORE,
            ),
        ];
        let checked = python_scope_binding_targets(
            &facts,
            |at| Ok(fixture_text(source, at)),
            &Cancellation::new(),
        )
        .unwrap();
        assert_eq!(
            checked,
            HashMap::from([
                ((body, OccurrenceRole::Reference), (4, 5)),
                ((body, OccurrenceRole::Read), (4, 5)),
                ((binder, OccurrenceRole::Write), (4, 5)),
            ])
        );
    }

    #[test]
    fn enclosing_assignment_write_requires_the_same_authored_comprehension() {
        use SyntaxFactKind::{Declaration, Module, Occurrence, Signature};

        let source = "def run(xs):\n    return [(last := x) for x in xs]\n";
        let full = span(0, source.len() as u64);
        let body = span(source.find("return").unwrap() as u64, full.end_byte());
        let expression = span(
            source.find('[').unwrap() as u64,
            source.rfind(']').unwrap() as u64 + 1,
        );
        let start = source.find("last").unwrap() as u64;
        let name = span(start, start + 4);
        let iterable = source.rfind("xs").unwrap() as u64;
        let facts = [
            fact(1, None, Module, full, "python.file.module"),
            fact(
                2,
                Some((1, 0)),
                Declaration,
                full,
                "python.function.declaration",
            ),
            fact(
                3,
                Some((2, 1)),
                Signature,
                body,
                "python.function_body.scope_type",
            ),
            fact(
                4,
                Some((2, 1)),
                Declaration,
                expression,
                "python.list_comprehension.declaration",
            ),
            fact(
                5,
                Some((4, 2)),
                Signature,
                span(iterable, iterable + 2),
                "python.first_comprehension_iterable.scope_type",
            ),
            fact(
                6,
                Some((4, 2)),
                Declaration,
                name,
                "python.enclosing_assignment_variable.declaration",
            ),
            fact(
                7,
                Some((6, 3)),
                Occurrence,
                name,
                "python.local_variable_name.definition",
            ),
            fact(
                8,
                Some((6, 3)),
                Occurrence,
                name,
                ENCLOSING_ASSIGNMENT_WRITE,
            ),
        ];
        let compare = |facts: &[SyntaxFact]| {
            python_scope_binding_targets(
                facts,
                |at| Ok(fixture_text(source, at)),
                &Cancellation::new(),
            )
            .unwrap()
        };
        assert_eq!(
            compare(&facts),
            HashMap::from([((name, OccurrenceRole::Write), (6, 7))])
        );
        let mut wrong_author = facts.clone();
        wrong_author[7] = fact(
            8,
            Some((2, 1)),
            Occurrence,
            name,
            ENCLOSING_ASSIGNMENT_WRITE,
        );
        assert!(compare(&wrong_author).is_empty());
        let mut moved_boundary = facts;
        moved_boundary[4] = fact(
            5,
            Some((4, 2)),
            Signature,
            name,
            "python.first_comprehension_iterable.scope_type",
        );
        assert!(compare(&moved_boundary).is_empty());
    }
}
