//! Joins a written export assignment to its compiler-selected Class value.

use super::umd::{
    Declaration, MAX_PROOFS, Range, current, declaration, declaration_geometry, exact,
    export_statement, header, inputs, native, observation_work, own_definition, physical, programs,
    range, unique,
};
use super::*;
use rootlight_ir::{FactRef, NormalizedIrDocument, OccurrenceTarget, SourceRef};
use serde_json::Value;

pub(crate) const USE: &str = "typescript.export_assignment_operand.reference";
pub(crate) const RULE: &str = "typescript-compiler-export-equals-v1.host-selected-programs";
const FIELD: &str = "export_equals_bindings";

pub(crate) struct Proof {
    pub(crate) ordinal: usize,
    pub(crate) occurrence: OccurrenceRecord,
    pub(crate) target: EntityRecord,
    pub(crate) target_definition: OccurrenceRecord,
    pub(crate) namespace: EntityRecord,
    pub(crate) namespace_definition: OccurrenceRecord,
    pub(crate) compiler: ProvenanceRecord,
    pub(crate) full: SourceRef,
    pub(crate) sources: Vec<SourceRef>,
    pub(crate) parents: Vec<FactRef>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Binding<'a> {
    source: &'a str,
    statement: Range,
    operand: Range,
    name: &'a str,
    target: Declaration,
    namespace: Declaration,
}

pub(crate) fn is_site(occurrence: &OccurrenceRecord) -> bool {
    occurrence.role == OccurrenceRole::Reference && occurrence.syntax_kind == USE
}

pub(super) fn selection_work(
    document: &NormalizedIrDocument,
    json: &super::compiler::CaptureJson,
) -> Option<usize> {
    observation_work(document, json, FIELD, |value| {
        let row = binding(value)?;
        [
            row.statement,
            row.operand,
            row.target.declaration,
            row.target.name,
            row.namespace.declaration,
            row.namespace.name,
        ]
        .into_iter()
        .try_fold(0usize, |total, range| {
            // Physical UTF-16 offsets may require scanning the decoded prefix.
            total.checked_add(range.end.div_ceil(4096))
        })
    })
}

pub(super) fn select_with_frame(
    document: &NormalizedIrDocument,
    frame: &super::SelectionFrame<'_>,
    capture: &super::compiler::Capture,
    json: &super::compiler::CaptureJson,
    cancellation: &Cancellation,
) -> Result<Vec<Proof>, ResolutionError> {
    frame.check(document)?;
    if capture.provenance.repository != document.repository
        || capture.provenance.generation != document.generation
        || !header(json, capture)
    {
        return Ok(Vec::new());
    }
    let Some(inputs) = inputs(&json.request, &frame.files) else {
        return Ok(Vec::new());
    };
    let Some(programs) = programs(
        json,
        &inputs,
        &frame.files,
        FIELD,
        binding,
        |row| {
            let operand = physical(row.operand, row.source, &inputs, &frame.files)?;
            Some((operand.span(), operand.span().file()))
        },
        cancellation,
    )?
    else {
        return Ok(Vec::new());
    };
    let mut sites = BTreeMap::new();
    let mut definitions = BTreeMap::new();
    for (ordinal, occurrence) in document.occurrences.iter().enumerate() {
        cancellation.check()?;
        if occurrence.role == OccurrenceRole::Definition
            && let OccurrenceTarget::Resolved { symbol } = occurrence.target
        {
            unique(&mut definitions, symbol, occurrence);
        }
        if is_site(occurrence)
            && matches!(&occurrence.target, OccurrenceTarget::Candidates { symbols, total_count: 2, completeness: rootlight_ir::CoverageStatus::Complete } if symbols.len() == 2)
        {
            unique(&mut sites, occurrence.source.span(), (ordinal, occurrence));
        }
    }
    let mut observed = BTreeMap::new();
    for program in &programs {
        for (&span, row) in &program.observations {
            cancellation.check()?;
            if let Some(row) = row {
                observed.entry(span).or_insert(*row);
            }
        }
    }

    let mut output = Vec::new();
    for (span, row) in observed {
        cancellation.check()?;
        if output.len() == MAX_PROOFS {
            break;
        }
        let Some((ordinal, occurrence)) = sites.get(&span).copied().flatten() else {
            continue;
        };
        let Some((text, _)) = inputs.get(row.source) else {
            continue;
        };
        if occurrence.repository != document.repository
            || occurrence.generation != document.generation
            || occurrence.file != span.file()
            || !current(&occurrence.source, &frame.files)
            || occurrence.evidence.source.as_ref() != Some(&occurrence.source)
            || occurrence.syntactic_text_hash != rootlight_ids::content_hash(row.name.as_bytes())
            || row.operand.get(text) != Some(row.name)
            || !row
                .statement
                .get(text)
                .is_some_and(|statement| export_statement(statement, row.name, false))
        {
            continue;
        }
        let OccurrenceTarget::Candidates { symbols, .. } = &occurrence.target else {
            continue;
        };
        let [first, second] = symbols.as_slice() else {
            continue;
        };
        let (Some(first), Some(second)) = (frame.entities.get(first), frame.entities.get(second))
        else {
            continue;
        };
        let (target, namespace) = match (first.kind, second.kind) {
            (EntityKind::Class, EntityKind::Namespace) => (*first, *second),
            (EntityKind::Namespace, EntityKind::Class) => (*second, *first),
            _ => continue,
        };
        let Some(ContainerRef::Entity(module)) = target.container else {
            continue;
        };
        if namespace.container != target.container
            || !frame.entities.get(&module).is_some_and(|owner| {
                owner.kind == EntityKind::Module
                    && owner.evidence.source.as_ref().is_some_and(|source| {
                        source.span().file() == span.file() && current(source, &frame.files)
                    })
            })
        {
            continue;
        }
        let exact_definition = |entity: &EntityRecord, declaration: Declaration| {
            let definition = definitions.get(&entity.id).copied().flatten()?;
            let name_source = physical(declaration.name, row.source, &inputs, &frame.files)?;
            (entity.language == "typescript"
                && entity.repository == document.repository
                && entity.generation == document.generation
                && !entity.flags.contains(&rootlight_ir::EntityFlag::Synthetic)
                && native(entity.provenance, document, frame)
                && entity.canonical_name == row.name
                && declaration.name.get(text) == Some(row.name)
                && definition.source == name_source
                && own_definition(entity, definition, &frame.files)
                && declaration_geometry(
                    entity,
                    declaration,
                    row.source,
                    &inputs,
                    &frame.files,
                    &["", "declare"],
                ))
            .then_some(definition)
        };
        let (Some(target_definition), Some(namespace_definition)) = (
            exact_definition(target, row.target),
            exact_definition(namespace, row.namespace),
        ) else {
            continue;
        };
        let Some(full) = physical(row.statement, row.source, &inputs, &frame.files) else {
            continue;
        };
        let mut applicable = programs
            .iter()
            .filter(|program| program.members.contains(&span.file()))
            .peekable();
        if applicable.peek().is_none() {
            continue;
        }
        let mut sources = Vec::new();
        let mut agreed = true;
        for program in applicable {
            cancellation.check()?;
            if !program.valid || program.observations.get(&span).copied().flatten() != Some(row) {
                agreed = false;
                break;
            }
            sources.extend(program.configurations.iter().cloned());
        }
        if !agreed {
            continue;
        }
        sources.extend([
            full.clone(),
            occurrence.source.clone(),
            target_definition.source.clone(),
            namespace_definition.source.clone(),
        ]);
        sources.extend(target.evidence.source.iter().cloned());
        sources.extend(namespace.evidence.source.iter().cloned());
        sources.sort_unstable();
        sources.dedup();
        let mut parents = capture.parents.iter().copied().collect::<Vec<_>>();
        parents.extend([
            FactRef::File(span.file()),
            FactRef::Fact(occurrence.provenance),
            FactRef::Fact(target_definition.id),
            FactRef::Fact(namespace_definition.id),
            FactRef::Entity(target.id),
            FactRef::Entity(namespace.id),
        ]);
        parents.sort_unstable();
        parents.dedup();
        output
            .try_reserve(1)
            .map_err(|_| ResolutionError::CountOverflow)?;
        output.push(Proof {
            ordinal,
            occurrence: occurrence.clone(),
            target: target.clone(),
            target_definition: target_definition.clone(),
            namespace: namespace.clone(),
            namespace_definition: namespace_definition.clone(),
            compiler: capture.provenance.clone(),
            full,
            sources,
            parents,
        });
    }
    Ok(output)
}

fn binding(value: &Value) -> Option<Binding<'_>> {
    if !exact(
        value,
        &[
            "source",
            "statement",
            "operand",
            "name",
            "target",
            "namespace",
        ],
    ) {
        return None;
    }
    let row = Binding {
        source: value["source"].as_str()?,
        statement: range(&value["statement"])?,
        operand: range(&value["operand"])?,
        name: value["name"].as_str()?,
        target: declaration(&value["target"])?,
        namespace: declaration(&value["namespace"])?,
    };
    ([".d.ts", ".d.mts", ".d.cts"]
        .into_iter()
        .any(|suffix| row.source.ends_with(suffix))
        && !row.name.is_empty()
        && row.statement.start < row.operand.start
        && row.statement.contains(row.operand)
        && disjoint(row.statement, row.target.declaration)
        && disjoint(row.statement, row.namespace.declaration)
        && disjoint(row.target.declaration, row.namespace.declaration))
    .then_some(row)
}

fn disjoint(a: Range, b: Range) -> bool {
    a.end <= b.start || b.end <= a.start
}
