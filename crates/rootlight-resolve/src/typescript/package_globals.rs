//! Binds an authored bare TypeScript Reference to a checked declaration only.

use super::umd::{Range, current, exact, physical, range, trivia, unique};
use super::{SelectionFrame, SourceOccurrences, compiler, program};
use crate::ResolutionError;
use rootlight_cancel::Cancellation;
use rootlight_ids::{FactId, content_hash};
use rootlight_ir::{
    AnalysisTier, BuildContextIdentity, FactRef, FileRecord, NormalizedIrDocument,
    OccurrenceRecord, OccurrenceRole, OccurrenceTarget, ProducerKind, ProvenanceRecord, SourceRef,
    SourceSpan, derive_occurrence_record_id, derive_provenance_record_id,
};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

const FIELD: &str = "package_global_calls";
const MAX_ROWS: usize = 8192;
const CALL: &str = "typescript.call.call";
pub(crate) const REFERENCE: &str = "typescript.identifier.reference";
pub(crate) const RULE: &str = "typescript-compiler-package-global-v1.host-selected-programs";
pub(crate) const DECLARATION_RULE: &str = "typescript-compiler-package-global-declaration-v1";

#[derive(Clone, Copy, PartialEq, Eq)]
struct Observation<'a> {
    source: &'a str,
    full: Range,
    callee: Range,
    name: &'a str,
    target: &'a str,
    declaration: Range,
    target_name: Range,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Declaration {
    pub(crate) path: String,
    pub(crate) digest: String,
    pub(crate) start: usize,
    pub(crate) end: usize,
    pub(crate) name: String,
}

pub(crate) struct Proof {
    pub(crate) ordinal: usize,
    pub(crate) reference: OccurrenceRecord,
    pub(crate) call: FactId,
    pub(crate) full: SourceRef,
    pub(crate) declaration: Declaration,
    pub(crate) applicable_programs: u16,
}

#[derive(Default)]
pub(crate) struct Selection {
    pub(crate) proofs: Vec<Proof>,
    pub(crate) compiler: Option<(AnalysisTier, BuildContextIdentity, Vec<FactRef>)>,
}

pub(crate) fn is_call(occurrence: &OccurrenceRecord) -> bool {
    occurrence.role == OccurrenceRole::CallSite && occurrence.syntax_kind == CALL
}

pub(super) fn row_work(json: &compiler::CaptureJson, programs: usize) -> Option<usize> {
    let mut rows = 0_usize;
    for program in json.response["programs"].as_array()? {
        if let Some(observations) = program.get(FIELD) {
            let observations = observations
                .as_array()
                .filter(|rows| rows.len() <= MAX_ROWS)?;
            rows = rows.checked_add(observations.len())?;
        }
    }
    (rows != 0)
        .then(|| rows.checked_mul(programs.checked_add(4)?))
        .flatten()
}

pub(super) fn select(
    document: &NormalizedIrDocument,
    frame: &SelectionFrame<'_>,
    capture: &compiler::Capture,
    programs: &program::Frame<'_>,
    sites: &SourceOccurrences,
    cancellation: &Cancellation,
) -> Result<Selection, ResolutionError> {
    let mut candidates = BTreeSet::new();
    let mut observations = Vec::new();
    for program in &programs.programs {
        cancellation.check()?;
        let mut rows = BTreeMap::new();
        if let Some(values) = program.packet.get(FIELD) {
            let Some(values) = values.as_array().filter(|rows| rows.len() <= MAX_ROWS) else {
                return Ok(Selection::default());
            };
            let mut previous = None;
            for value in values {
                cancellation.check()?;
                let Some(row) = observation(value) else {
                    return Ok(Selection::default());
                };
                let Some(site) = physical(row.callee, row.source, &programs.inputs, &frame.files)
                else {
                    return Ok(Selection::default());
                };
                if previous.is_some_and(|(path, end): (&str, usize)| {
                    if path == row.source {
                        end > row.callee.start
                    } else {
                        path.encode_utf16().cmp(row.source.encode_utf16()).is_gt()
                    }
                }) || !program.package_members.contains(row.target)
                    || !program.package_reads.contains(row.target)
                    || !program.members.contains(&site.span().file())
                    || !program.reads.contains(&site.span().file())
                {
                    return Ok(Selection::default());
                }
                previous = Some((row.source, row.callee.end));
                unique(&mut rows, site.span(), row);
                candidates.insert(site.span());
            }
        }
        observations.push(rows);
    }

    let mut proofs = Vec::new();
    for span in candidates {
        cancellation.check()?;
        let Some((ordinal, reference, call)) = sites.package_call_pair(span, &document.occurrences)
        else {
            continue;
        };
        if !native_pair(document, frame, reference, call) {
            continue;
        }
        let Some((row, applicable_programs)) = unanimous(span, programs, &observations) else {
            continue;
        };
        let Some((full, declaration)) = written_selection(row, programs, frame) else {
            continue;
        };
        if reference.syntactic_text_hash != content_hash(row.name.as_bytes())
            || !contains(&full, &reference.source)
        {
            continue;
        }
        proofs.push(Proof {
            ordinal,
            reference: reference.clone(),
            call: call.id,
            full,
            declaration,
            applicable_programs,
        });
    }
    // Dependent edges from another successful producer are not replaceable here.
    let selected: BTreeSet<_> = proofs
        .iter()
        .flat_map(|proof| [proof.reference.id, proof.call])
        .collect();
    if selected.is_empty() {
        return Ok(Selection::default());
    }
    let mut related = BTreeSet::new();
    for edge in &document.relations {
        cancellation.check()?;
        for endpoint in [edge.subject, edge.object] {
            if let rootlight_ir::RelationEndpoint::Occurrence(id) = endpoint
                && selected.contains(&id)
            {
                related.insert(id);
            }
        }
    }
    proofs.retain(|proof| !related.contains(&proof.reference.id) && !related.contains(&proof.call));
    Ok(Selection {
        compiler: (!proofs.is_empty()).then(|| {
            (
                capture.provenance.tier,
                capture.provenance.build_context,
                capture.parents.iter().copied().collect(),
            )
        }),
        proofs,
    })
}

fn unanimous<'a>(
    span: SourceSpan,
    programs: &program::Frame<'a>,
    observations: &[BTreeMap<SourceSpan, Option<Observation<'a>>>],
) -> Option<(Observation<'a>, u16)> {
    let mut selected = None;
    let mut applicable_programs = 0_u16;
    for (ordinal, (program, rows)) in programs.programs.iter().zip(observations).enumerate() {
        if !program.members.contains(&span.file()) {
            continue;
        }
        if !program.valid || program.library_config_read || !program.reads.contains(&span.file()) {
            return None;
        }
        let row = *rows.get(&span)?.as_ref()?;
        if selected.is_some_and(|selected| row != selected) {
            return None;
        }
        selected = Some(row);
        applicable_programs |= 1_u16.checked_shl(u32::try_from(ordinal).ok()?)?;
    }
    Some((selected?, applicable_programs))
}

fn observation(value: &Value) -> Option<Observation<'_>> {
    let target = &value["target"];
    if !exact(value, &["source", "call", "callee", "name", "target"])
        || !exact(target, &["path", "declaration", "name"])
    {
        return None;
    }
    let row = Observation {
        source: value["source"].as_str()?,
        full: range(&value["call"])?,
        callee: range(&value["callee"])?,
        name: value["name"].as_str()?,
        target: target["path"].as_str()?,
        declaration: range(&target["declaration"])?,
        target_name: range(&target["name"])?,
    };
    (row.full.start == row.callee.start
        && row.full.end > row.callee.end
        && row.declaration.start == row.target_name.start
        && row.declaration.end > row.target_name.end
        && !row.name.contains('\\')
        && rootlight_adapter_sdk::canonical_ecmascript_identifier(row.name, 256)
            .is_some_and(|name| name == row.name))
    .then_some(row)
}

fn written_selection(
    row: Observation<'_>,
    programs: &program::Frame<'_>,
    frame: &SelectionFrame<'_>,
) -> Option<(SourceRef, Declaration)> {
    let (text, file) = programs.inputs.get(row.source)?;
    let file = frame.files.get(file)?;
    if !matches!(
        file.path.rsplit_once('.').map(|(_, ext)| ext),
        Some("ts" | "tsx" | "mts" | "cts")
    ) || [".d.ts", ".d.mts", ".d.cts"]
        .iter()
        .any(|suffix| file.path.ends_with(suffix))
    {
        return None;
    }
    let (package, _, sha) = programs.package.declaration(row.target)?;
    let invocation = trivia(text.get(row.callee.end..row.full.end)?)?;
    let annotation = trivia(package.get(row.target_name.end..row.declaration.end)?)?;
    if row.callee.get(text)? != row.name
        || row.target_name.get(package)? != row.name
        || !invocation.starts_with(['(', '<'])
        || !row.full.get(text)?.ends_with(')')
        || trivia(annotation.strip_prefix(':')?)?.is_empty()
        || row.declaration.get(package)?.ends_with([',', ';'])
    {
        return None;
    }
    let full = physical(row.full, row.source, &programs.inputs, &frame.files)?;
    Some((
        full,
        Declaration {
            path: row.target.to_owned(),
            digest: sha.to_owned(),
            start: row.declaration.start,
            end: row.declaration.end,
            name: row.name.to_owned(),
        },
    ))
}

fn native_pair(
    document: &NormalizedIrDocument,
    frame: &SelectionFrame<'_>,
    reference: &OccurrenceRecord,
    call: &OccurrenceRecord,
) -> bool {
    let Some(file) = frame.files.get(&reference.file).copied() else {
        return false;
    };
    reference.source == call.source
        && reference.enclosing == call.enclosing
        && reference.syntactic_text_hash == call.syntactic_text_hash
        && file.language == "typescript"
        && current(&reference.source, &frame.files)
        && reference.enclosing.is_none_or(|owner| {
            frame.entities.get(&owner).is_some_and(|owner| {
                owner.language == "typescript"
                    && owner.evidence.source.as_ref().is_some_and(|source| {
                        current(source, &frame.files) && contains(source, &reference.source)
                    })
            })
        })
        && [reference, call].into_iter().all(|site| {
            site.target
                == OccurrenceTarget::Unresolved {
                    text_hash: site.syntactic_text_hash,
                }
                && site.evidence.source.as_ref() == Some(&site.source)
                && site.evidence.derivation.is_empty()
                && derive_occurrence_record_id(site).ok() == Some(site.id)
                && frame
                    .provenance
                    .get(&site.provenance)
                    .is_some_and(|parent| {
                        parent.language == "typescript"
                            && parent.repository == document.repository
                            && parent.generation == document.generation
                            && (parent.producer_kind == ProducerKind::Parser
                                && parent.producer.name() == "rootlight-first-slice-treesitter"
                                && parent.rule.is_none()
                                && parent
                                    .input_sources
                                    .iter()
                                    .any(|input| contains(input, &site.source))
                                || reference.provenance == call.provenance
                                    && project_source_producer(parent, file, &site.source))
                    })
        })
}

fn project_source_producer(parent: &ProvenanceRecord, file: &FileRecord, site: &SourceRef) -> bool {
    // Deep project refinement keeps its own direct occurrences at coincident parser sites.
    let Some(full) = file.evidence.source.as_ref() else {
        return false;
    };
    parent.id == file.provenance
        && parent.producer_kind == ProducerKind::Derivation
        && parent.producer.name() == "rootlight-project-semantics"
        && parent.frontend_version.as_deref() == Some("rootlight-project-structural-v1")
        && parent.tier == AnalysisTier::TierB
        && parent.rule.as_deref() == Some("rootlight.project-structural.v1")
        && parent.derivation_parents.is_empty()
        && full.span().start_byte() == 0
        && full.span().end_byte() == file.byte_length
        && contains(full, site)
        && parent.input_sources.as_slice() == std::slice::from_ref(full)
        && parent.evidence_sources.as_slice() == std::slice::from_ref(full)
        && derive_provenance_record_id(parent).ok() == Some(parent.id)
}

pub(crate) fn contains(owner: &SourceRef, site: &SourceRef) -> bool {
    owner.repository() == site.repository()
        && owner.generation() == site.generation()
        && owner.content_hash() == site.content_hash()
        && owner.span().file() == site.span().file()
        && owner.span().start_byte() <= site.span().start_byte()
        && owner.span().end_byte() >= site.span().end_byte()
}
