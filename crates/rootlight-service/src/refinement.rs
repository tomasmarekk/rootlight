//! Preserves source evidence when project analysis refines structural output.
//! Project records retain precedence except for source-certified binding recovery.
//! Missing occurrences keep their source certificates and transitive evidence.

mod assignment_writes;
mod identifier_effects;
mod typescript_calls;
mod typescript_imports;

#[cfg(test)]
/// Exposes in-place call admission for atomic proof and quota regressions.
pub(super) fn retain_typescript_calls_for_test(
    project: &mut NormalizedIrDocument,
    structural: &[NormalizedIrDocument],
    limits: &IrLimits,
    cancellation: &Cancellation,
) -> Result<BTreeSet<FactRef>, FirstSliceError> {
    typescript_calls::retain(project, structural, limits, cancellation)
}

#[cfg(test)]
/// Exposes in-place import admission for atomic refusal regression checks.
pub(super) fn retain_typescript_imports_for_test(
    project: &mut NormalizedIrDocument,
    structural: &[NormalizedIrDocument],
    limits: &IrLimits,
    cancellation: &Cancellation,
) -> Result<BTreeSet<FactRef>, FirstSliceError> {
    typescript_imports::retain(project, structural, limits, cancellation)
}

use super::{
    Cancellation, FirstSliceError, FirstSliceResource, check_cancellation, checked_resource_length,
    extension_payload_bytes, merged_document_version, normalized_record_count,
};
use std::collections::{BTreeMap, BTreeSet};

use rootlight_ids::{ContentHash, FactId, FileId, GenerationId, RepositoryId, SymbolId};
use rootlight_ir::{
    ContainerRef, CoverageRecord, CoverageScope, CoverageStatus, DiagnosticRecord, EntityKind,
    EntityRecord, ExtensionEnvelope, FactDomain, FactEvidence, FactRef, FileRecord, IrLimits,
    LEXICAL_EXTENSION_NAMESPACE, NormalizedIrDocument, OccurrenceRecord, OccurrenceRole,
    OccurrenceTarget, ProvenanceRecord, RelationEndpoint, RelationRecord,
    SYMBOL_IDENTITY_CLAIM_NAMESPACE, SkippedRegion, SkippedRegionReason, SourceMappingRecord,
    SourceRef, SourceSpan, derive_coverage_record_id,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Record<'a> {
    File(&'a FileRecord),
    Entity(&'a EntityRecord),
    Occurrence(&'a OccurrenceRecord),
    Relation(&'a RelationRecord),
    Provenance(&'a ProvenanceRecord),
    Mapping(&'a SourceMappingRecord),
    Coverage(&'a CoverageRecord),
    Skipped(&'a SkippedRegion),
    Diagnostic(&'a DiagnosticRecord),
    Extension(&'a ExtensionEnvelope),
}

impl Record<'_> {
    fn key(self) -> FactRef {
        match self {
            Self::File(record) => FactRef::File(record.id),
            Self::Entity(record) => FactRef::Entity(record.id),
            Self::Occurrence(record) => FactRef::Fact(record.id),
            Self::Relation(record) => FactRef::Fact(record.id),
            Self::Provenance(record) => FactRef::Fact(record.id),
            Self::Mapping(record) => FactRef::Fact(record.id),
            Self::Coverage(record) => FactRef::Fact(record.id),
            Self::Skipped(record) => FactRef::Fact(record.id),
            Self::Diagnostic(record) => FactRef::Fact(record.id),
            Self::Extension(record) => FactRef::Fact(record.id),
        }
    }

    fn slot(self) -> usize {
        match self {
            Self::File(_) => 0,
            Self::Entity(_) => 1,
            Self::Occurrence(_) => 2,
            Self::Relation(_) => 3,
            Self::Provenance(_) => 4,
            Self::Mapping(_) => 5,
            Self::Coverage(_) => 6,
            Self::Skipped(_) => 7,
            Self::Diagnostic(_) => 8,
            Self::Extension(_) => 9,
        }
    }

    fn dependencies(self, mut visit: impl FnMut(FactRef)) {
        let evidence: Option<(_, &FactEvidence)> = match self {
            Self::File(record) => Some((record.provenance, &record.evidence)),
            Self::Entity(record) => {
                match record.container {
                    Some(ContainerRef::File(file)) => visit(FactRef::File(file)),
                    Some(ContainerRef::Entity(entity)) => visit(FactRef::Entity(entity)),
                    Some(ContainerRef::Repository(_)) | None => {}
                }
                Some((record.provenance, &record.evidence))
            }
            Self::Occurrence(record) => {
                visit(FactRef::File(record.file));
                if let Some(enclosing) = record.enclosing {
                    visit(FactRef::Entity(enclosing));
                }
                match &record.target {
                    OccurrenceTarget::Resolved { symbol } => visit(FactRef::Entity(*symbol)),
                    OccurrenceTarget::Candidates { symbols, .. } => {
                        for symbol in symbols {
                            visit(FactRef::Entity(*symbol));
                        }
                    }
                    OccurrenceTarget::Unresolved { .. } => {}
                }
                visit(FactRef::File(record.source.span().file()));
                Some((record.provenance, &record.evidence))
            }
            Self::Relation(record) => {
                for endpoint in [record.subject, record.object] {
                    if let Some(reference) = endpoint_reference(endpoint) {
                        visit(reference);
                    }
                }
                Some((record.provenance, &record.evidence))
            }
            Self::Provenance(record) => {
                for source in record.input_sources.iter().chain(&record.evidence_sources) {
                    visit(FactRef::File(source.span().file()));
                }
                for reference in &record.derivation_parents {
                    visit(*reference);
                }
                None
            }
            Self::Mapping(record) => {
                visit(FactRef::File(record.from.span().file()));
                visit(FactRef::File(record.to.span().file()));
                Some((record.provenance, &record.evidence))
            }
            Self::Coverage(record) => {
                match record.scope {
                    CoverageScope::File(file) => visit(FactRef::File(file)),
                    CoverageScope::Entity(entity) => visit(FactRef::Entity(entity)),
                    CoverageScope::Repository(_) => {}
                }
                Some((record.provenance, &record.evidence))
            }
            Self::Skipped(record) => {
                visit(FactRef::File(record.source.span().file()));
                Some((record.provenance, &record.evidence))
            }
            Self::Diagnostic(record) => {
                if let Some(source) = &record.source {
                    visit(FactRef::File(source.span().file()));
                }
                Some((record.provenance, &record.evidence))
            }
            Self::Extension(record) => Some((record.provenance, &record.evidence)),
        };
        if let Some((provenance, evidence)) = evidence {
            visit(FactRef::Fact(provenance));
            if let Some(source) = &evidence.source {
                visit(FactRef::File(source.span().file()));
            }
            for reference in &evidence.derivation {
                visit(*reference);
            }
        }
    }

    fn append(self, document: &mut NormalizedIrDocument) {
        match self {
            Self::File(record) => document.files.push(record.clone()),
            Self::Entity(record) => document.entities.push(record.clone()),
            Self::Occurrence(record) => document.occurrences.push(record.clone()),
            Self::Relation(record) => document.relations.push(record.clone()),
            Self::Provenance(record) => document.provenance.push(record.clone()),
            Self::Mapping(record) => document.source_mappings.push(record.clone()),
            Self::Coverage(record) => document.coverage_records.push(record.clone()),
            Self::Skipped(record) => document.skipped_regions.push(record.clone()),
            Self::Diagnostic(record) => document.diagnostics.push(record.clone()),
            Self::Extension(record) => document.extensions.push(record.clone()),
        }
    }
}

fn records(document: &NormalizedIrDocument) -> impl Iterator<Item = Record<'_>> {
    document
        .files
        .iter()
        .map(Record::File)
        .chain(document.entities.iter().map(Record::Entity))
        .chain(document.occurrences.iter().map(Record::Occurrence))
        .chain(document.relations.iter().map(Record::Relation))
        .chain(document.provenance.iter().map(Record::Provenance))
        .chain(document.source_mappings.iter().map(Record::Mapping))
        .chain(document.coverage_records.iter().map(Record::Coverage))
        .chain(document.skipped_regions.iter().map(Record::Skipped))
        .chain(document.diagnostics.iter().map(Record::Diagnostic))
        .chain(document.extensions.iter().map(Record::Extension))
}

#[derive(Default)]
struct SourceSignatures {
    rewritten: BTreeMap<FactId, Option<ExtensionEnvelope>>,
    rebound: BTreeMap<FactId, ExtensionEnvelope>,
}

fn source_signature_batches(
    project: &NormalizedIrDocument,
    structural: &[NormalizedIrDocument],
    cancellation: &Cancellation,
) -> Result<SourceSignatures, FirstSliceError> {
    let mut project_producers = BTreeMap::<SymbolId, FactId>::new();
    let mut project_functions = BTreeMap::<SourceSpan, Vec<&EntityRecord>>::new();
    for entity in &project.entities {
        check_cancellation(cancellation)?;
        project_producers.insert(entity.id, entity.provenance);
        if entity.language == "typescript"
            && entity.kind == EntityKind::Function
            && let Some(source) = &entity.evidence.source
        {
            project_functions
                .entry(source.span())
                .or_default()
                .push(entity);
        }
    }

    let mut signatures = SourceSignatures::default();
    for document in structural {
        for batch in &document.extensions {
            check_cancellation(cancellation)?;
            if batch.namespace != LEXICAL_EXTENSION_NAMESPACE
                || batch.version != rootlight_ir::LEXICAL_SIGNATURE_BATCH_VERSION
            {
                continue;
            }
            let children = rootlight_ir::decode_lexical_signature_batch_envelope_with_checkpoint(
                batch,
                || cancellation.check().is_ok(),
            );
            check_cancellation(cancellation)?;
            let children = children.map_err(|_| FirstSliceError::Identity)?;
            let original = children.len();
            let mut retained = Vec::new();
            retained
                .try_reserve_exact(original)
                .map_err(|_| FirstSliceError::Limits)?;
            for child in children {
                check_cancellation(cancellation)?;
                let [FactRef::Entity(symbol)] = child.evidence.derivation.as_slice() else {
                    return Err(FirstSliceError::Identity);
                };
                let project_producer = project_producers.get(symbol).copied();
                if project_producer != Some(child.provenance) {
                    let native = document
                        .entities
                        .binary_search_by_key(symbol, |entity| entity.id)
                        .ok()
                        .map(|index| &document.entities[index]);
                    if project_producer.is_some()
                        && native.is_none_or(|owner| {
                            owner.provenance != child.provenance
                                || child
                                    .evidence
                                    .source
                                    .as_ref()
                                    .zip(owner.evidence.source.as_ref())
                                    .is_none_or(|(signature, definition)| {
                                        signature.span().file() != definition.span().file()
                                            || signature.content_hash() != definition.content_hash()
                                    })
                        })
                    {
                        return Err(FirstSliceError::Identity);
                    }
                    if let Some(native) = native
                        && let Some(rebound) = rebind_source_signature(
                            &child,
                            native,
                            &project_functions,
                            cancellation,
                        )?
                    {
                        if let Some(previous) =
                            signatures.rebound.insert(rebound.id, rebound.clone())
                            && previous != rebound
                        {
                            return Err(FirstSliceError::Identity);
                        }
                        continue;
                    }
                    // A signature batch must retain a single producer's ownership.
                    if project_producer.is_some() {
                        continue;
                    }
                }
                retained.push(child);
            }
            if retained.len() != original {
                let replacement = (!retained.is_empty())
                    .then(|| rootlight_ir::new_lexical_signature_batch_envelope(&retained))
                    .transpose()
                    .map_err(|_| FirstSliceError::Identity)?;
                if let Some(prior) = signatures.rewritten.get(&batch.id)
                    && prior != &replacement
                {
                    return Err(FirstSliceError::Identity);
                }
                signatures.rewritten.insert(batch.id, replacement);
            }
        }
    }
    Ok(signatures)
}

fn rebind_source_signature(
    child: &ExtensionEnvelope,
    native: &EntityRecord,
    project_functions: &BTreeMap<SourceSpan, Vec<&EntityRecord>>,
    cancellation: &Cancellation,
) -> Result<Option<ExtensionEnvelope>, FirstSliceError> {
    let Some(extent) = &native.evidence.source else {
        return Ok(None);
    };
    let Some(candidates) = project_functions.get(&extent.span()) else {
        return Ok(None);
    };
    let mut owner = None;
    for candidate in candidates {
        check_cancellation(cancellation)?;
        if candidate.container == native.container
            && identifier_effects::same_declaration(native, candidate)
            && owner.replace(*candidate).is_some()
        {
            return Ok(None);
        }
    }
    let (Some(owner), Some(source)) = (owner, child.evidence.source.as_ref()) else {
        return Ok(None);
    };
    if child.provenance != native.provenance
        || source.repository() != extent.repository()
        || source.generation() != extent.generation()
        || source.content_hash() != extent.content_hash()
        || source.span().file() != extent.span().file()
        || source.span().start_byte() < extent.span().start_byte()
        || source.span().end_byte() > extent.span().end_byte()
    {
        return Ok(None);
    }
    // A standalone envelope can keep the parser's signature evidence on an
    // equivalent project declaration without mixing owners in a signature batch.
    let lexical = rootlight_ir::decode_lexical_evidence_envelope(child)
        .and_then(|evidence| {
            rootlight_ir::rebind_lexical_evidence_subject(&evidence, FactRef::Entity(owner.id))
        })
        .map_err(|_| FirstSliceError::Identity)?;
    rootlight_ir::new_lexical_evidence_envelope(
        child.repository,
        child.generation,
        child.provenance,
        source.clone(),
        &lexical,
    )
    .map(Some)
    .map_err(|_| FirstSliceError::Identity)
}

fn endpoint_reference(endpoint: RelationEndpoint) -> Option<FactRef> {
    match endpoint {
        RelationEndpoint::Repository(_) => None,
        RelationEndpoint::File(file) => Some(FactRef::File(file)),
        RelationEndpoint::Entity(entity) => Some(FactRef::Entity(entity)),
        RelationEndpoint::Occurrence(occurrence) => Some(FactRef::Fact(occurrence)),
    }
}

fn occurrence_site(
    record: &OccurrenceRecord,
) -> (
    OccurrenceRole,
    RepositoryId,
    GenerationId,
    SourceSpan,
    ContentHash,
) {
    // Line hints are presentation-only; differing hints cannot create another
    // occurrence at the same authoritative generation-bound byte span.
    (
        record.role,
        record.source.repository(),
        record.source.generation(),
        record.source.span(),
        record.source.content_hash(),
    )
}

fn unproved_invocation_gap_detail(record: &OccurrenceRecord) -> Option<&'static str> {
    if record.role != OccurrenceRole::CallSite
        || !matches!(record.target, OccurrenceTarget::Unresolved { text_hash } if text_hash == record.syntactic_text_hash)
        || record.repository != record.source.repository()
        || record.generation != record.source.generation()
        || record.file != record.source.span().file()
        || record.evidence.source.as_ref() != Some(&record.source)
    {
        return None;
    }
    match record.syntax_kind.as_str() {
        "javascript.unproved_constructor.call" | "typescript.unproved_constructor.call" => {
            Some("ecmascript-constructor-binding-and-dispatch-unavailable")
        }
        "javascript.unproved_invocation.call" | "typescript.unproved_invocation.call" => {
            Some("ecmascript-invocation-binding-and-dispatch-unavailable")
        }
        _ => None,
    }
}

fn invocation_gap_site(
    source: &SourceRef,
    provenance: FactId,
) -> (RepositoryId, GenerationId, SourceSpan, ContentHash, FactId) {
    (
        source.repository(),
        source.generation(),
        source.span(),
        source.content_hash(),
        provenance,
    )
}

fn identifier_effect_action(label: &str) -> Option<&str> {
    let tail = label
        .strip_prefix("javascript.unproved_identifier_")
        .or_else(|| label.strip_prefix("typescript.unproved_identifier_"))?
        .strip_suffix(".reference")?;
    let (operator, action) = tail.rsplit_once('_')?;
    if !matches!(
        operator,
        "assign"
            | "add"
            | "subtract"
            | "multiply"
            | "divide"
            | "remainder"
            | "exponent"
            | "shift_left"
            | "shift_right"
            | "shift_unsigned"
            | "bit_and"
            | "bit_xor"
            | "bit_or"
            | "logical_and"
            | "logical_or"
            | "nullish"
            | "prefix_increment"
            | "postfix_increment"
            | "prefix_decrement"
            | "postfix_decrement"
    ) {
        return None;
    }
    match action {
        "write" => Some(action),
        "read" if operator != "assign" => Some(action),
        _ => None,
    }
}

fn member_effect_action(label: &str) -> Option<&str> {
    let tail = label
        .strip_prefix("javascript.unproved_member_")
        .or_else(|| label.strip_prefix("typescript.unproved_member_"))?
        .strip_suffix(".reference")?;
    let (operator, action) = tail.rsplit_once('_')?;
    let operator = operator.strip_prefix("subscript_").unwrap_or(operator);
    if !matches!(
        operator,
        "assign"
            | "add"
            | "subtract"
            | "multiply"
            | "divide"
            | "remainder"
            | "exponent"
            | "shift_left"
            | "shift_right"
            | "shift_unsigned"
            | "bit_and"
            | "bit_xor"
            | "bit_or"
            | "prefix_increment"
            | "postfix_increment"
            | "prefix_decrement"
            | "postfix_decrement"
            | "delete"
    ) {
        return None;
    }
    match action {
        "write" => Some(action),
        "read" if !matches!(operator, "assign" | "delete") => Some(action),
        _ => None,
    }
}

#[cfg(test)]
#[test]
fn member_deletion_effect_is_write_only() {
    for language in ["javascript", "typescript"] {
        for access in ["member", "member_subscript"] {
            let write = format!("{language}.unproved_{access}_delete_write.reference");
            let read = format!("{language}.unproved_{access}_delete_read.reference");
            assert_eq!(member_effect_action(&write), Some("write"));
            assert_eq!(member_effect_action(&read), None);
        }
        let identifier = format!("{language}.unproved_identifier_delete_write.reference");
        assert_eq!(identifier_effect_action(&identifier), None);
    }
}

const IDENTIFIER_EFFECT_GAP: &str = "ecmascript-identifier-effect-binding-and-legality-unavailable";
const MEMBER_EFFECT_GAP: &str = "ecmascript-member-effect-binding-and-legality-unavailable";
const IDENTIFIER_VALUE_GAP: &str = "ecmascript-identifier-value-binding-unavailable";
const MEMBER_VALUE_GAP: &str = "ecmascript-member-value-binding-unavailable";

fn source_effect_role_and_gap(label: &str) -> Option<(OccurrenceRole, &'static str)> {
    match label {
        "typescript.iteration_write_identifier.reference"
        | "javascript.iteration_write_identifier.reference" => {
            return Some((OccurrenceRole::Write, IDENTIFIER_VALUE_GAP));
        }
        "typescript.iteration_write_member.reference"
        | "javascript.iteration_write_member.reference"
        | "typescript.iteration_write_element.reference"
        | "javascript.iteration_write_element.reference" => {
            return Some((OccurrenceRole::Write, MEMBER_VALUE_GAP));
        }

        "typescript.value_load_identifier.reference"
        | "javascript.value_load_identifier.reference" => {
            return Some((OccurrenceRole::Read, IDENTIFIER_VALUE_GAP));
        }
        "typescript.value_load_member.reference"
        | "javascript.value_load_member.reference"
        | "typescript.value_load_element.reference"
        | "javascript.value_load_element.reference" => {
            return Some((OccurrenceRole::Read, MEMBER_VALUE_GAP));
        }
        _ => {}
    }

    if let Some(action) = member_effect_action(label) {
        let role = if action == "read" {
            OccurrenceRole::Read
        } else {
            OccurrenceRole::Write
        };
        return Some((role, MEMBER_EFFECT_GAP));
    }
    let role = match identifier_effect_action(label)? {
        "read" => OccurrenceRole::Read,
        _ => OccurrenceRole::Write,
    };
    Some((role, IDENTIFIER_EFFECT_GAP))
}
type SourceEffectGapSite = (
    &'static str,
    RepositoryId,
    GenerationId,
    SourceSpan,
    SourceSpan,
    ContentHash,
    FactId,
);

fn identifier_effect_contains(full: &SourceRef, name: &SourceRef) -> bool {
    full.repository() == name.repository()
        && full.generation() == name.generation()
        && full.content_hash() == name.content_hash()
        && full.span().file() == name.span().file()
        && name.span().start_byte() < name.span().end_byte()
        && full.span().start_byte() <= name.span().start_byte()
        && name.span().end_byte() <= full.span().end_byte()
}

fn source_effect_gap_site(
    name: &SourceRef,
    full: &SourceRef,
    provenance: FactId,
    detail: &'static str,
) -> Option<SourceEffectGapSite> {
    (identifier_effect_contains(full, name)
        && (full.span() != name.span()
            || matches!(detail, IDENTIFIER_VALUE_GAP | MEMBER_VALUE_GAP)))
    .then_some((
        detail,
        name.repository(),
        name.generation(),
        name.span(),
        full.span(),
        name.content_hash(),
        provenance,
    ))
}

fn checked_source_effect_site(
    record: &OccurrenceRecord,
    document: &NormalizedIrDocument,
    current_file: Option<&rootlight_ir::FileRecord>,
    cancellation: &Cancellation,
) -> Result<Option<SourceEffectGapSite>, FirstSliceError> {
    let Some((role, detail)) = source_effect_role_and_gap(&record.syntax_kind) else {
        return Ok(None);
    };
    check_cancellation(cancellation)?;
    let language = if record.syntax_kind.starts_with("javascript.") {
        "javascript"
    } else {
        "typescript"
    };
    let full = record
        .evidence
        .source
        .as_ref()
        .ok_or(FirstSliceError::Identity)?;
    let key = source_effect_gap_site(&record.source, full, record.provenance, detail)
        .ok_or(FirstSliceError::Identity)?;
    let file = current_file.ok_or(FirstSliceError::Identity)?;
    let mut producer = None;
    for row in &document.provenance {
        check_cancellation(cancellation)?;
        if row.id == record.provenance && producer.replace(row).is_some() {
            return Err(FirstSliceError::Identity);
        }
    }
    let producer = producer.ok_or(FirstSliceError::Identity)?;
    let mut language_covered = file.language == language;
    if !language_covered
        && matches!(
            file.language.as_str(),
            "html" | "markdown" | "astro" | "svelte"
        )
    {
        // Guest modules retain their own language and body under the host Parser.
        for module in &document.entities {
            check_cancellation(cancellation)?;
            language_covered |= module.kind == rootlight_ir::EntityKind::Module
                && module.language == language
                && module.repository == record.repository
                && module.generation == record.generation
                && module.provenance == record.provenance
                && module.evidence.source.as_ref().is_some_and(|body| {
                    identifier_effect_contains(body, full)
                        && body.span().end_byte() <= file.byte_length
                });
        }
    }
    let mut covered = false;
    for input in &producer.input_sources {
        check_cancellation(cancellation)?;
        covered |= identifier_effect_contains(input, full);
    }
    if record.repository != document.repository
        || record.generation != document.generation
        || record.repository != record.source.repository()
        || record.generation != record.source.generation()
        || record.file != record.source.span().file()
        || record.role != role
        || !matches!(record.target, OccurrenceTarget::Unresolved { text_hash } if text_hash == record.syntactic_text_hash)
        || !record.evidence.derivation.is_empty()
        || rootlight_ir::derive_occurrence_record_id(record).ok() != Some(record.id)
        || file.repository != record.repository
        || file.generation != record.generation
        || file.id != record.file
        || !language_covered
        || file.content_hash != record.source.content_hash()
        || full.span().end_byte() > file.byte_length
        || producer.repository != record.repository
        || producer.generation != record.generation
        // Embedded syntax retains the physical host's direct Parser provenance.
        || producer.language != file.language
        || producer.producer_kind != rootlight_ir::ProducerKind::Parser
        || producer.tier != rootlight_ir::AnalysisTier::TierD
        || producer.rule.is_some()
        || !producer.derivation_parents.is_empty()
        || rootlight_ir::derive_provenance_record_id(producer).ok() != Some(producer.id)
        || !covered
    {
        return Err(FirstSliceError::Identity);
    }
    Ok(Some(key))
}

/// Retains missing source occurrences and their validated structural evidence.
///
/// Existing project records take precedence except for certified native assignment
/// and call targets recovering a candidate or unresolved site. Supplemental coverage describes only
/// retained evidence from its original producer. Returns a typed identity,
/// cancellation or resource error before the caller can append an incomplete
/// evidence graph to the publication document.
pub(super) fn retain_structural_occurrences(
    mut project: NormalizedIrDocument,
    structural: &[NormalizedIrDocument],
    limits: &IrLimits,
    cancellation: &Cancellation,
) -> Result<NormalizedIrDocument, FirstSliceError> {
    check_cancellation(cancellation)?;
    checked_resource_length(
        0,
        normalized_record_count(&project)?,
        limits.max_total_records,
        FirstSliceResource::Records,
    )?;
    let mut consumed_native =
        assignment_writes::retain(&mut project, structural, limits, cancellation)?;
    consumed_native.extend(typescript_imports::retain(
        &mut project,
        structural,
        limits,
        cancellation,
    )?);
    consumed_native.extend(typescript_calls::retain(
        &mut project,
        structural,
        limits,
        cancellation,
    )?);
    let mut available = BTreeSet::new();
    for record in records(&project) {
        check_cancellation(cancellation)?;
        available.insert(record.key());
    }
    let sites = project
        .occurrences
        .iter()
        .map(occurrence_site)
        .collect::<BTreeSet<_>>();
    let mut pending = BTreeSet::new();
    let mut affected_files = BTreeSet::new();
    let mut unproved_invocations = BTreeMap::<_, BTreeSet<(&'static str, FactRef)>>::new();
    let mut identifier_effects = BTreeMap::<SourceEffectGapSite, BTreeSet<FactRef>>::new();
    let mut identifier_effect_occurrences = BTreeSet::new();
    let mut source_owner_occurrences = BTreeSet::new();
    let current_files = project
        .files
        .iter()
        .map(|file| (file.id, file))
        .collect::<BTreeMap<_, _>>();
    let mut input_count = 0;
    for document in structural {
        check_cancellation(cancellation)?;
        input_count = checked_resource_length(
            input_count,
            normalized_record_count(document)?,
            limits.max_total_records,
            FirstSliceResource::Records,
        )?;
        project.version = merged_document_version(&project, document)?;
        for occurrence in &document.occurrences {
            check_cancellation(cancellation)?;
            if !consumed_native.contains(&FactRef::Fact(occurrence.id))
                && !sites.contains(&occurrence_site(occurrence))
            {
                pending.insert(FactRef::Fact(occurrence.id));
                affected_files.insert(occurrence.file);
                if occurrence.syntax_kind.starts_with("typescript.")
                    && (matches!(
                        occurrence.role,
                        OccurrenceRole::Documentation | OccurrenceRole::StringEvidence
                    ) || (occurrence.role == OccurrenceRole::CallSite
                        && matches!(occurrence.target, OccurrenceTarget::Unresolved { .. })))
                {
                    source_owner_occurrences.insert(FactRef::Fact(occurrence.id));
                }
                if let Some(key) = checked_source_effect_site(
                    occurrence,
                    document,
                    current_files.get(&occurrence.file).copied(),
                    cancellation,
                )? {
                    identifier_effect_occurrences.insert(FactRef::Fact(occurrence.id));
                    identifier_effects
                        .entry(key)
                        .or_default()
                        .insert(FactRef::Fact(occurrence.id));
                }
                if let Some(detail) = unproved_invocation_gap_detail(occurrence)
                    && current_files.get(&occurrence.file).is_some_and(|file| {
                        file.repository == occurrence.repository
                            && file.generation == occurrence.generation
                            && file.content_hash == occurrence.source.content_hash()
                            && occurrence.source.span().start_byte()
                                < occurrence.source.span().end_byte()
                            && occurrence.source.span().end_byte() <= file.byte_length
                    })
                {
                    unproved_invocations
                        .entry(invocation_gap_site(
                            &occurrence.source,
                            occurrence.provenance,
                        ))
                        .or_default()
                        .insert((detail, FactRef::Fact(occurrence.id)));
                }
            }
        }
    }
    drop(current_files);
    let signatures = source_signature_batches(&project, structural, cancellation)?;
    if pending.is_empty() && signatures.rebound.is_empty() {
        return Ok(project);
    }

    let mut index = BTreeMap::new();
    for signature in signatures.rebound.values() {
        check_cancellation(cancellation)?;
        let record = Record::Extension(signature);
        pending.insert(record.key());
        index.insert(record.key(), record);
    }
    let mut associated: BTreeMap<FactRef, BTreeSet<FactRef>> = BTreeMap::new();
    let mut matched_identifier_effect_gaps = BTreeSet::new();
    for document in structural {
        for record in records(document) {
            check_cancellation(cancellation)?;
            let record = if let Record::Extension(extension) = record
                && let Some(replacement) = signatures.rewritten.get(&extension.id)
            {
                let Some(replacement) = replacement.as_ref() else {
                    continue;
                };
                Record::Extension(replacement)
            } else {
                record
            };
            if consumed_native.contains(&record.key()) {
                continue;
            }
            if let Some(previous) = index.insert(record.key(), record)
                && previous != record
            {
                return Err(FirstSliceError::Identity);
            }
            match record {
                Record::File(file) if !available.contains(&FactRef::File(file.id)) => {
                    return Err(FirstSliceError::Identity);
                }
                Record::Relation(relation) => {
                    for endpoint in [relation.subject, relation.object] {
                        if let RelationEndpoint::Occurrence(occurrence) = endpoint {
                            if identifier_effect_occurrences.contains(&FactRef::Fact(occurrence))
                                && matches!(
                                    relation.predicate,
                                    rootlight_ir::RelationPredicate::Reads
                                        | rootlight_ir::RelationPredicate::Writes
                                        | rootlight_ir::RelationPredicate::RefersTo
                                        | rootlight_ir::RelationPredicate::Calls
                                        | rootlight_ir::RelationPredicate::DispatchCandidate
                                )
                            {
                                return Err(FirstSliceError::Identity);
                            }
                            associated
                                .entry(FactRef::Fact(occurrence))
                                .or_default()
                                .insert(record.key());
                        }
                    }
                }
                Record::Extension(extension)
                    if matches!(
                        extension.namespace.as_str(),
                        SYMBOL_IDENTITY_CLAIM_NAMESPACE | LEXICAL_EXTENSION_NAMESPACE
                    ) =>
                {
                    if extension.namespace == LEXICAL_EXTENSION_NAMESPACE
                        && (extension.version == rootlight_ir::LEXICAL_SUMMARY_BATCH_VERSION
                            || extension.version == rootlight_ir::LEXICAL_SIGNATURE_BATCH_VERSION)
                    {
                        for subject in &extension.evidence.derivation {
                            associated.entry(*subject).or_default().insert(record.key());
                        }
                    } else if let [subject] = extension.evidence.derivation.as_slice() {
                        associated.entry(*subject).or_default().insert(record.key());
                    }
                }
                Record::Coverage(coverage)
                    if matches!(
                        coverage.domain,
                        FactDomain::Occurrences | FactDomain::Extensions | FactDomain::Diagnostics
                    ) && matches!(coverage.scope, CoverageScope::File(file) if affected_files.contains(&file)) =>
                {
                    // Every structural occurrence is retained or superseded at its exact
                    // source. Optional evidence coverage is adjusted to its retained subset.
                    pending.insert(record.key());
                }
                Record::Skipped(skipped)
                    if matches!(
                        skipped.detail.as_str(),
                        IDENTIFIER_EFFECT_GAP
                            | MEMBER_EFFECT_GAP
                            | IDENTIFIER_VALUE_GAP
                            | MEMBER_VALUE_GAP
                    ) =>
                {
                    let detail = match skipped.detail.as_str() {
                        MEMBER_VALUE_GAP => MEMBER_VALUE_GAP,
                        IDENTIFIER_VALUE_GAP => IDENTIFIER_VALUE_GAP,
                        MEMBER_EFFECT_GAP => MEMBER_EFFECT_GAP,
                        _ => IDENTIFIER_EFFECT_GAP,
                    };
                    if let Some(full) = skipped.evidence.source.as_ref()
                        && let Some(key) = source_effect_gap_site(
                            &skipped.source,
                            full,
                            skipped.provenance,
                            detail,
                        )
                        && let Some(effects) = identifier_effects.get(&key)
                    {
                        if skipped.repository != skipped.source.repository()
                            || skipped.generation != skipped.source.generation()
                            || skipped.domain != FactDomain::Relations
                            || skipped.reason != SkippedRegionReason::UnsupportedConstruct
                            || !skipped.evidence.derivation.is_empty()
                            || rootlight_ir::derive_skipped_region_id(skipped).ok()
                                != Some(skipped.id)
                        {
                            return Err(FirstSliceError::Identity);
                        }
                        matched_identifier_effect_gaps.insert(key);
                        // Empty derivation keeps a superseded peer role outside this closure.
                        for effect in effects {
                            check_cancellation(cancellation)?;
                            associated.entry(*effect).or_default().insert(record.key());
                        }
                    }
                }
                Record::Skipped(skipped)
                    if skipped.domain == FactDomain::Occurrences
                        && affected_files.contains(&skipped.source.span().file()) =>
                {
                    pending.insert(record.key());
                }
                Record::Skipped(skipped)
                    if skipped.domain == FactDomain::Relations
                        && skipped.reason == SkippedRegionReason::UnsupportedConstruct
                        && skipped.repository == skipped.source.repository()
                        && skipped.generation == skipped.source.generation()
                        && skipped.evidence.source.as_ref() == Some(&skipped.source) =>
                {
                    if let Some(invocations) = unproved_invocations
                        .get(&invocation_gap_site(&skipped.source, skipped.provenance))
                    {
                        // Only a newly retained native invocation owns this uncertainty.
                        // File-wide relation gaps could contradict stronger project evidence.
                        for &(detail, invocation) in invocations {
                            check_cancellation(cancellation)?;
                            if skipped.detail == detail {
                                associated
                                    .entry(invocation)
                                    .or_default()
                                    .insert(record.key());
                            }
                        }
                    }
                }
                Record::Diagnostic(diagnostic)
                    if diagnostic
                        .source
                        .as_ref()
                        .is_some_and(|source| affected_files.contains(&source.span().file())) =>
                {
                    pending.insert(record.key());
                }
                _ => {}
            }
        }
    }

    for key in identifier_effects.keys() {
        check_cancellation(cancellation)?;
        if !matched_identifier_effect_gaps.contains(key) {
            return Err(FirstSliceError::Identity);
        }
    }
    source_owner_occurrences.extend(identifier_effect_occurrences);
    let owner_overrides = identifier_effects::Overrides::new(
        &project,
        &index,
        &available,
        &source_owner_occurrences,
        cancellation,
    )?;
    let mut retained = BTreeSet::new();
    while let Some(reference) = pending.pop_first() {
        check_cancellation(cancellation)?;
        // Existing project identities stop traversal: structural metadata must
        // not replace a stronger semantic record or its identity claim.
        if available.contains(&reference) || !retained.insert(reference) {
            continue;
        }
        let record = owner_overrides.record(
            &reference,
            *index.get(&reference).ok_or(FirstSliceError::Identity)?,
        );
        record.dependencies(|dependency| {
            let dependency = owner_overrides.original_key(dependency);
            if !available.contains(&dependency) && !retained.contains(&dependency) {
                pending.insert(dependency);
            }
        });
        if let Some(dependents) = associated.get(&reference) {
            pending.extend(dependents);
        }
    }
    drop(sites);

    let mut counts = [
        project.files.len(),
        project.entities.len(),
        project.occurrences.len(),
        project.relations.len(),
        project.provenance.len(),
        project.source_mappings.len(),
        project.coverage_records.len(),
        project.skipped_regions.len(),
        project.diagnostics.len(),
        project.extensions.len(),
    ];
    let bounds = [
        (limits.max_files, FirstSliceResource::Files),
        (limits.max_entities, FirstSliceResource::Entities),
        (limits.max_occurrences, FirstSliceResource::Occurrences),
        (limits.max_relations, FirstSliceResource::Relations),
        (
            limits.max_provenance_records,
            FirstSliceResource::Provenance,
        ),
        (
            limits.max_source_mappings,
            FirstSliceResource::SourceMappings,
        ),
        (limits.max_coverage_records, FirstSliceResource::Coverage),
        (
            limits.max_skipped_regions,
            FirstSliceResource::SkippedRegions,
        ),
        (limits.max_diagnostics, FirstSliceResource::Diagnostics),
        (limits.max_extensions, FirstSliceResource::Extensions),
    ];
    checked_resource_length(
        normalized_record_count(&project)?,
        retained.len(),
        limits.max_total_records,
        FirstSliceResource::Records,
    )?;
    let mut extension_bytes = extension_payload_bytes(project.extensions.iter())?;
    for reference in &retained {
        check_cancellation(cancellation)?;
        let record = owner_overrides.record(
            reference,
            *index.get(reference).ok_or(FirstSliceError::Identity)?,
        );
        let slot = record.slot();
        let (maximum, resource) = bounds[slot];
        counts[slot] = checked_resource_length(counts[slot], 1, maximum, resource)?;
        if let Record::Extension(extension) = record {
            extension_bytes = checked_resource_length(
                extension_bytes,
                extension.payload.len(),
                limits.max_total_extension_bytes,
                FirstSliceResource::ExtensionBytes,
            )?;
        }
    }
    reserve(&mut project.files, counts[0])?;
    reserve(&mut project.entities, counts[1])?;
    reserve(&mut project.occurrences, counts[2])?;
    reserve(&mut project.relations, counts[3])?;
    reserve(&mut project.provenance, counts[4])?;
    reserve(&mut project.source_mappings, counts[5])?;
    reserve(&mut project.coverage_records, counts[6])?;
    reserve(&mut project.skipped_regions, counts[7])?;
    reserve(&mut project.diagnostics, counts[8])?;
    reserve(&mut project.extensions, counts[9])?;
    let mut optional_counts = BTreeMap::<(FactDomain, FileId, FactId), u64>::new();
    for record in records(&project).chain(retained.iter().filter_map(|key| {
        index
            .get(key)
            .copied()
            .map(|record| owner_overrides.record(key, record))
    })) {
        check_cancellation(cancellation)?;
        let group = match record {
            Record::Extension(extension) => extension.evidence.source.as_ref().map(|source| {
                (
                    FactDomain::Extensions,
                    source.span().file(),
                    extension.provenance,
                )
            }),
            Record::Diagnostic(diagnostic) => diagnostic.source.as_ref().map(|source| {
                (
                    FactDomain::Diagnostics,
                    source.span().file(),
                    diagnostic.provenance,
                )
            }),
            _ => None,
        };
        if let Some(group) = group {
            let count = optional_counts.entry(group).or_default();
            let logical = match record {
                Record::Extension(extension)
                    if extension.namespace == LEXICAL_EXTENSION_NAMESPACE =>
                {
                    super::optional_extension_logical_count(extension)?
                }
                _ => 1,
            };
            *count = count.checked_add(logical).ok_or(FirstSliceError::Limits)?;
        }
    }
    for reference in retained {
        check_cancellation(cancellation)?;
        let record = owner_overrides.record(
            &reference,
            *index.get(&reference).ok_or(FirstSliceError::Identity)?,
        );
        if let Record::Coverage(coverage) = record
            && matches!(
                coverage.domain,
                FactDomain::Extensions | FactDomain::Diagnostics
            )
            && let CoverageScope::File(file) = coverage.scope
        {
            // Structural claims and lexical metadata may be superseded individually.
            // Never charge their omissions to a different provider's file coverage.
            let mut coverage = (*coverage).clone();
            let indexed = optional_counts
                .get(&(coverage.domain, file, coverage.provenance))
                .copied()
                .unwrap_or(0);
            let omitted = coverage
                .indexed
                .checked_sub(indexed)
                .ok_or(FirstSliceError::Identity)?;
            coverage.indexed = indexed;
            coverage.skipped = coverage
                .skipped
                .checked_add(omitted)
                .ok_or(FirstSliceError::Limits)?;
            if omitted > 0 && coverage.status != CoverageStatus::Unknown {
                coverage.status = CoverageStatus::Bounded;
            }
            coverage.id =
                derive_coverage_record_id(&coverage).map_err(|_| FirstSliceError::Identity)?;
            project.coverage_records.push(coverage);
        } else {
            record.append(&mut project);
        }
    }
    Ok(project)
}

fn reserve<T>(records: &mut Vec<T>, total: usize) -> Result<(), FirstSliceError> {
    let additional = total
        .checked_sub(records.len())
        .ok_or(FirstSliceError::Limits)?;
    records
        .try_reserve_exact(additional)
        .map_err(|_| FirstSliceError::Limits)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signature_batch_refinement_retains_each_owned_subject_and_logical_coverage() {
        let rootlight_ir::IrDocument::NormalizedV1_1(mut structural) =
            rootlight_ir::decode_ir_document(
                include_bytes!("../../../tests/fixtures/compatibility/ir/1.1/document.json"),
                &IrLimits::default(),
                &rootlight_ir::ExtensionSupport::default(),
            )
            .unwrap()
        else {
            panic!("fixture uses normalized IR");
        };
        let first = structural.entities[0].clone();
        let mut second = first.clone();
        second.id = rootlight_ids::SymbolId::from_bytes([205; 20]);
        second.canonical_name = "second".to_owned();
        second.display_name = "second".to_owned();
        second.qualified_name = "second".to_owned();
        structural.entities.push(second.clone());
        structural.entities.sort_unstable_by_key(|entity| entity.id);
        let children = [(&first, "fn first()"), (&second, "fn second()")]
            .into_iter()
            .map(|(entity, text)| {
                let lexical = rootlight_ir::LexicalEvidenceV1::from_complete_text(
                    rootlight_ir::LexicalEvidenceKind::Signature,
                    FactRef::Entity(entity.id),
                    rootlight_ir::LexicalEvidenceFormat::SourceText,
                    text,
                )
                .unwrap();
                rootlight_ir::new_lexical_evidence_envelope(
                    structural.repository,
                    structural.generation,
                    entity.provenance,
                    entity.evidence.source.clone().unwrap(),
                    &lexical,
                )
                .unwrap()
            })
            .collect::<Vec<_>>();
        structural.extensions =
            vec![rootlight_ir::new_lexical_signature_batch_envelope(&children).unwrap()];
        let source = first.evidence.source.clone().unwrap();
        let mut coverage = CoverageRecord {
            id: FactId::from_bytes([0; 20]),
            repository: structural.repository,
            generation: structural.generation,
            scope: CoverageScope::File(source.span().file()),
            domain: FactDomain::Extensions,
            tier: rootlight_ir::AnalysisTier::TierB,
            status: CoverageStatus::Complete,
            discovered: 2,
            indexed: 2,
            skipped: 0,
            provenance: first.provenance,
            evidence: FactEvidence {
                source: Some(source),
                derivation: Vec::new(),
            },
        };
        coverage.id = derive_coverage_record_id(&coverage).unwrap();
        structural.coverage_records.push(coverage);
        let mut project = structural.clone();
        project.entities.clear();
        project.occurrences.clear();
        project.relations.clear();
        project.extensions.clear();
        project.coverage_records.clear();
        project.skipped_regions.clear();
        project.diagnostics.clear();
        let mut authoritative = project.clone();
        let mut project_owner = first.clone();
        project_owner.provenance = FactId::from_bytes([114; 20]);
        assert_ne!(project_owner.provenance, first.provenance);
        authoritative.entities.push(project_owner);
        let filtered = source_signature_batches(
            &authoritative,
            std::slice::from_ref(&structural),
            &Cancellation::new(),
        )
        .unwrap();
        let updated = filtered.rewritten[&structural.extensions[0].id]
            .as_ref()
            .unwrap();
        assert_eq!(
            rootlight_ir::decode_lexical_signature_batch_envelope(updated).unwrap(),
            vec![children[1].clone()]
        );
        let retained = retain_structural_occurrences(
            project,
            &[structural],
            &IrLimits::default(),
            &Cancellation::new(),
        )
        .unwrap();
        assert!(retained.entities.iter().any(|entity| entity.id == first.id));
        assert!(
            retained
                .entities
                .iter()
                .any(|entity| entity.id == second.id)
        );
        assert_eq!(retained.extensions.len(), 1);
        let mut expected = children;
        expected.sort_unstable_by_key(|child| child.id);
        assert_eq!(
            rootlight_ir::decode_lexical_signature_batch_envelope(&retained.extensions[0]).unwrap(),
            expected
        );
        let coverage = retained
            .coverage_records
            .iter()
            .find(|coverage| coverage.domain == FactDomain::Extensions)
            .unwrap();
        assert_eq!(
            (coverage.discovered, coverage.indexed, coverage.skipped),
            (2, 2, 0)
        );
    }
}
