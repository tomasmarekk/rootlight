//! Binds the written UMD alias at a direct construction's lexical Reference.

use super::umd::{
    Declaration, MAX_PROOFS, ObservationFrame, ObservationWork, Proof, Range, current, exact,
    export_statement, native, observation_work, own_definition, physical, range, trivia, unique,
};
use super::*;
use rootlight_ir::{
    EntityFlag, FactDomain, FactRef, NormalizedIrDocument, OccurrenceTarget, SkippedRegionReason,
};
use serde_json::Value;

const FIELD: &str = "umd_constructor_alias_bindings";
const CALL: &str = "typescript.unproved_constructor.call";
const DEFINITION: &str = "typescript.umd_namespace_export_name.definition";
const GAP: &str = "ecmascript-constructor-binding-and-dispatch-unavailable";
pub(crate) const USE: &str = "typescript.identifier.reference";
pub(crate) const RULE: &str = "typescript-compiler-umd-constructor-alias-v1.host-selected-programs";

#[derive(Clone, Copy, Eq, PartialEq)]
struct Binding<'a> {
    source: &'a str,
    construction: Range,
    callee: Range,
    name: &'a str,
    provider: &'a str,
    alias: Declaration,
}

#[derive(Default)]
pub(super) struct NativeSites<'a> {
    references: BTreeMap<SourceSpan, Option<(usize, &'a OccurrenceRecord)>>,
    calls: BTreeMap<SourceSpan, Option<&'a OccurrenceRecord>>,
    definitions: BTreeMap<SourceSpan, Option<&'a OccurrenceRecord>>,
}

impl<'a> NativeSites<'a> {
    pub(super) fn observe(&mut self, ordinal: usize, occurrence: &'a OccurrenceRecord) {
        let span = occurrence.source.span();
        if occurrence.role == OccurrenceRole::Reference && occurrence.syntax_kind == USE {
            unique(&mut self.references, span, (ordinal, occurrence));
        } else if is_call(occurrence) {
            unique(&mut self.calls, span, occurrence);
        } else if is_definition(occurrence) {
            unique(&mut self.definitions, span, occurrence);
        }
    }
}

pub(crate) fn is_call(occurrence: &OccurrenceRecord) -> bool {
    occurrence.role == OccurrenceRole::CallSite
        && occurrence.syntax_kind == CALL
        && unresolved(occurrence)
}

pub(crate) fn is_definition(occurrence: &OccurrenceRecord) -> bool {
    occurrence.role == OccurrenceRole::Definition && occurrence.syntax_kind == DEFINITION
}

fn unresolved(occurrence: &OccurrenceRecord) -> bool {
    occurrence.target
        == (OccurrenceTarget::Unresolved {
            text_hash: occurrence.syntactic_text_hash,
        })
}

pub(super) fn selection_work(
    document: &NormalizedIrDocument,
    capture: &super::compiler::Capture,
    json: &super::compiler::CaptureJson,
) -> Option<ObservationWork> {
    let mut work = observation_work(document, capture, json, FIELD, |value| {
        let row = binding(value)?;
        [
            row.construction,
            row.callee,
            row.alias.declaration,
            row.alias.name,
        ]
        .into_iter()
        .try_fold(0usize, |total, range| {
            total.checked_add(range.end.div_ceil(4096))
        })
    })?;
    if work.common != 0 {
        work.rows = work.rows.checked_add(document.skipped_regions.len())?;
    }
    Some(work)
}

pub(super) fn select_with_frame(
    document: &NormalizedIrDocument,
    frame: &super::SelectionFrame<'_>,
    capture: &super::compiler::Capture,
    observations: &ObservationFrame<'_>,
    cancellation: &Cancellation,
) -> Result<Vec<Proof>, ResolutionError> {
    let inputs = &observations.inputs;
    let Some(programs) = observations.programs(
        FIELD,
        binding,
        |row| {
            let callee = physical(row.callee, row.source, inputs, &frame.files)?;
            let alias = physical(row.alias.name, row.provider, inputs, &frame.files)?;
            Some((callee.span(), alias.span().file()))
        },
        cancellation,
    )?
    else {
        return Ok(Vec::new());
    };

    let sites = &observations.constructor_sites;
    let mut gaps = BTreeMap::new();
    for gap in &document.skipped_regions {
        cancellation.check()?;
        if gap.domain == FactDomain::Relations
            && gap.reason == SkippedRegionReason::UnsupportedConstruct
            && gap.detail == GAP
        {
            unique(&mut gaps, gap.source.span(), gap);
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
        let Some((ordinal, reference)) = sites.references.get(&span).copied().flatten() else {
            continue;
        };
        let Some(call) = sites.calls.get(&span).copied().flatten() else {
            continue;
        };
        let Some(gap) = gaps.get(&span).copied().flatten() else {
            continue;
        };
        if !unresolved(reference)
            || !native(reference.provenance, document, frame)
            || !frame
                .provenance
                .get(&call.provenance)
                .is_some_and(|producer| {
                    producer.producer_kind == ProducerKind::Parser
                        && native(producer.id, document, frame)
                })
            || observations.related.contains(&reference.id)
            || observations.related.contains(&call.id)
            || reference.source != call.source
            || reference.source != gap.source
            || !current(&reference.source, &frame.files)
            || reference.evidence.source.as_ref() != Some(&reference.source)
            || call.evidence.source.as_ref() != Some(&call.source)
            || gap.evidence.source.as_ref() != Some(&gap.source)
            || call.provenance != gap.provenance
            || call.enclosing != reference.enclosing
            || call.syntactic_text_hash != reference.syntactic_text_hash
            || reference.syntactic_text_hash != rootlight_ids::content_hash(row.name.as_bytes())
        {
            continue;
        }

        let Some((source, _)) = inputs.get(row.source) else {
            continue;
        };
        if row.callee.get(source) != Some(row.name)
            || source
                .get(row.construction.start..row.callee.start)
                .and_then(|text| text.strip_prefix("new"))
                .filter(|tail| !tail.is_empty())
                .and_then(trivia)
                != Some("")
        {
            continue;
        }
        let Some(full) = physical(row.construction, row.source, inputs, &frame.files) else {
            continue;
        };
        let Some(prefix) = physical(
            Range {
                start: row.construction.start,
                end: row.callee.end,
            },
            row.source,
            inputs,
            &frame.files,
        ) else {
            continue;
        };
        let Some(alias) = physical(row.alias.name, row.provider, inputs, &frame.files) else {
            continue;
        };
        let Some(definition) = sites.definitions.get(&alias.span()).copied().flatten() else {
            continue;
        };
        let OccurrenceTarget::Resolved { symbol } = definition.target else {
            continue;
        };
        let Some(&target) = frame.entities.get(&symbol) else {
            continue;
        };
        let Some(ContainerRef::Entity(module)) = target.container else {
            continue;
        };
        if target.kind != EntityKind::Export
            || target.language != "typescript"
            || target.flags.contains(&EntityFlag::Synthetic)
            || target.canonical_name != row.name
            || !native(target.provenance, document, frame)
            || definition.source != alias
            || !own_definition(target, definition, &frame.files)
            || !frame.entities.get(&module).is_some_and(|owner| {
                owner.kind == EntityKind::Module
                    && owner.container == Some(ContainerRef::File(alias.span().file()))
            })
        {
            continue;
        }
        let Some((provider, _)) = inputs.get(row.provider) else {
            continue;
        };
        if row.alias.name.get(provider) != Some(row.name)
            || !row
                .alias
                .declaration
                .get(provider)
                .is_some_and(|text| export_statement(text, row.name, true))
        {
            continue;
        }
        let Some(alias_full) = physical(row.alias.declaration, row.provider, inputs, &frame.files)
        else {
            continue;
        };
        let shortest = Range {
            start: row.alias.declaration.start,
            end: row.alias.name.end,
        };
        if target.evidence.source.as_ref() != Some(&alias_full)
            && target.evidence.source != physical(shortest, row.provider, inputs, &frame.files)
        {
            continue;
        }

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
            full,
            prefix.clone(),
            reference.source.clone(),
            alias,
            alias_full,
        ]);
        sources.extend(target.evidence.source.iter().cloned());
        sources.sort_unstable();
        sources.dedup();
        let mut parents = capture.parents.iter().copied().collect::<Vec<_>>();
        parents.extend([
            FactRef::File(reference.file),
            FactRef::File(definition.file),
            FactRef::Fact(reference.provenance),
            FactRef::Fact(call.id),
            FactRef::Fact(gap.id),
            FactRef::Fact(definition.id),
            FactRef::Entity(target.id),
        ]);
        parents.sort_unstable();
        parents.dedup();
        output
            .try_reserve(1)
            .map_err(|_| ResolutionError::CountOverflow)?;
        output.push(Proof {
            ordinal,
            occurrence: reference.clone(),
            target: target.clone(),
            target_definition: definition.clone(),
            compiler: capture.provenance.clone(),
            full: prefix,
            sources,
            parents,
        });
    }
    Ok(output)
}

fn binding(value: &Value) -> Option<Binding<'_>> {
    if !exact(
        value,
        &["source", "construction", "callee", "name", "target"],
    ) || !exact(&value["target"], &["path", "declaration", "name"])
    {
        return None;
    }
    let target = &value["target"];
    let alias = target.as_object()?;
    let row = Binding {
        source: value["source"].as_str()?,
        construction: range(&value["construction"])?,
        callee: range(&value["callee"])?,
        name: value["name"].as_str()?,
        provider: alias.get("path")?.as_str()?,
        alias: Declaration {
            declaration: range(alias.get("declaration")?)?,
            name: range(alias.get("name")?)?,
        },
    };
    (row.source != row.provider
        && row.construction.start < row.callee.start
        && row.construction.contains(row.callee)
        && row.alias.declaration.start < row.alias.name.start
        && row.alias.declaration.contains(row.alias.name)
        && !row.name.is_empty())
    .then_some(row)
}
