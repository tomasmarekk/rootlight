//! Join native Python scope witnesses to written declarations within the same source.

use std::collections::HashMap;

use rootlight_cancel::Cancellation;
use rootlight_ids::FileId;
use rootlight_ir::{OccurrenceRole, SourceSpan};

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

/// Identify uses that require a written type parameter binding.
pub fn python_type_parameter_use_role(label: &str) -> Option<OccurrenceRole> {
    match label {
        "python.type_parameter_use.reference" => Some(OccurrenceRole::TypeUse),
        "python.type_parameter_value.reference" => Some(OccurrenceRole::Reference),
        "python.type_parameter_value_read.reference" => Some(OccurrenceRole::Read),
        _ => None,
    }
}

/// Identify source roles that require a native Python scope witness.
pub fn python_scope_binding_role(label: &str) -> Option<OccurrenceRole> {
    python_scope_directive_role(label).or_else(|| python_type_parameter_use_role(label))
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
        && matches!(fact.syntax_kind().as_str(), BEFORE | AFTER)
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
        ) {
            return Ok(Some(parent));
        }
        child = parent;
    }
    Ok(None)
}

fn definition_span(marker: &SyntaxFact, use_span: SourceSpan) -> Option<SourceSpan> {
    let span = marker.span();
    let length = use_span.end_byte().checked_sub(use_span.start_byte())?;
    if marker.syntax_kind().as_str() == BEFORE && span.end_byte() == use_span.end_byte() {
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
) -> Result<HashMap<(SourceSpan, OccurrenceRole), (u64, u64)>, AdapterError> {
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
) -> Result<HashMap<(SourceSpan, OccurrenceRole), (u64, u64)>, AdapterError> {
    scope_targets(facts, text, true, cancel)
}

fn scope_targets<'src>(
    facts: &[SyntaxFact],
    text: impl Fn(SourceSpan) -> Result<&'src str, AdapterError>,
    type_parameters: bool,
    cancel: &Cancellation,
) -> Result<HashMap<(SourceSpan, OccurrenceRole), (u64, u64)>, AdapterError> {
    cancel.check()?;
    if !facts.iter().any(is_python_scope_target_marker) {
        return Ok(HashMap::new());
    }
    let mut ids = HashMap::new();
    let mut markers = HashMap::<(FileId, u64, bool), Option<&SyntaxFact>>::new();
    let mut definitions = HashMap::new();
    ids.try_reserve(facts.len())
        .map_err(|_| SinkError::AllocationFailed)?;
    for fact in facts {
        cancel.check()?;
        if ids.insert(fact.local_id(), fact).is_some() {
            return Ok(HashMap::new());
        }
        let span = fact.span();
        if is_python_scope_target_marker(fact) {
            let before = fact.syntax_kind().as_str() == BEFORE;
            let endpoint = if before {
                span.end_byte()
            } else {
                span.start_byte()
            };
            unique(&mut markers, (span.file(), endpoint, before), fact)?;
        } else if fact.kind() == SyntaxFactKind::Occurrence
            && (fact.syntax_kind().as_str() == NAME
                || (type_parameters && fact.syntax_kind().as_str() == TYPE_PARAMETER_NAME))
        {
            unique(&mut definitions, span, fact)?;
        }
    }
    let mut targets = HashMap::new();
    for fact in facts {
        cancel.check()?;
        let label = fact.syntax_kind().as_str();
        let type_use = type_parameters
            .then(|| python_type_parameter_use_role(label))
            .flatten();
        let Some(role) = type_use.or_else(|| python_scope_directive_role(label)) else {
            continue;
        };
        if fact.kind() != SyntaxFactKind::Occurrence || label == UNKNOWN {
            continue;
        }
        let span = fact.span();
        let before = markers.get(&(span.file(), span.end_byte(), true));
        let after = markers.get(&(span.file(), span.start_byte(), false));
        let marker = match (before, after) {
            (Some(Some(marker)), None) | (None, Some(Some(marker))) => *marker,
            _ => continue,
        };
        let Some(binding) = definition_span(marker, span) else {
            continue;
        };
        let Some(Some(name)) = definitions.get(&binding) else {
            continue;
        };
        let Some(declaration) = name.parent().and_then(|id| ids.get(&id).copied()) else {
            continue;
        };
        let var = declaration.span();
        let (expected_declaration, expected_name) = if type_use.is_some() {
            (TYPE_PARAMETER, TYPE_PARAMETER_NAME)
        } else {
            (VARIABLE, NAME)
        };
        if declaration.kind() != SyntaxFactKind::Declaration
            || declaration.syntax_kind().as_str() != expected_declaration
            || name.syntax_kind().as_str() != expected_name
            || var.file() != binding.file()
            || var.start_byte() != binding.start_byte()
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
        let Some(destination) = owner(&ids, declaration, cancel)? else {
            continue;
        };
        let mut current = owner(&ids, fact, cancel)?;
        let mut valid = false;
        if type_use.is_some() {
            if destination.kind() != SyntaxFactKind::Declaration {
                continue;
            }
        } else if label.starts_with("python.nonlocal_") {
            if destination.syntax_kind().as_str() != "python.function.declaration" {
                continue;
            }
            current = if let Some(scope) = current {
                owner(&ids, scope, cancel)?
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
            current = owner(&ids, scope, cancel)?;
        }
        if valid {
            unique(
                &mut targets,
                (span, role),
                (declaration.local_id(), name.local_id()),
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
                |at| Ok(&text[at.start_byte() as usize..at.end_byte() as usize]),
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
}
