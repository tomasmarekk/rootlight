//! Source-backed IR for compiler-approved keyed Vue loops.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use rootlight_adapter_sdk::{AnalysisLimits, GenerationBoundSnapshot, ParseRequest};
use rootlight_adapter_treesitter::NativeVueKeyedLoop;
use rootlight_adapters::typescript_program::{
    ReviewedVueCompilerExecution, TypeScriptProgramOrigin, TypeScriptProgramRequest,
    TypeScriptProgramResult, TypeScriptProgramVueTemplateWitness,
};
use rootlight_ir::{
    Confidence, ContainerRef, EntityFlag, EntityVisibility, EvidenceKind, ExtensionEnvelope,
    FactRef, OccurrenceTarget, SymbolIdentityClaim, derive_occurrence_record_id,
    new_symbol_identity_claim_envelope,
};

use super::*;

const PROJECT: &str = "/__rootlight_project__/";
const RULE: &str = "vue.v-for.key-receiver/1";

pub(super) struct Capture<'a> {
    pub(super) request: &'a TypeScriptProgramRequest,
    pub(super) result: &'a TypeScriptProgramResult,
    pub(super) snapshots: &'a [GenerationBoundSnapshot<'a>],
    pub(super) review: &'a ReviewedVueCompilerExecution,
    pub(super) compiler: &'a ProvenanceRecord,
    pub(super) response: &'a [ExtensionEnvelope],
}

struct Site<'a> {
    snapshot: &'a GenerationBoundSnapshot<'a>,
    quoted: SourceRef,
    body: SourceRef,
    loop_site: NativeVueKeyedLoop,
    literal: Option<&'a OccurrenceRecord>,
    occupied: bool,
}

pub(super) fn project<'a>(
    document: &'a NormalizedIrDocument,
    capture: Capture<'a>,
    parser: &dyn StructuralPreflight,
    analysis: &AnalysisLimits,
    cancellation: &Cancellation,
    admission: &mut dyn FnMut(u64) -> Result<(), FirstSliceError>,
) -> Result<NormalizedIrDocument, FirstSliceError> {
    let mut output = NormalizedIrDocument::empty(document.repository, document.generation);
    output.version = document.version;
    let mut sites = selected_sites(&capture, parser, analysis, cancellation, admission)?;
    if sites.is_empty() {
        return Ok(output);
    }

    // Keyed bodies are sparse. Find exact literal anchors and collisions together
    // instead of traversing the generation once for every compiler witness.
    for row in &document.occurrences {
        check_cancellation(cancellation)?;
        if let Some(site) = covering_site(&mut sites, &row.source) {
            if row.source == site.quoted
                && row.role == OccurrenceRole::StringEvidence
                && row.syntax_kind == "typescript.string.string"
            {
                site.occupied |= site.literal.replace(row).is_some();
            } else if encloses(&site.body, &row.source) {
                site.occupied = true;
            }
        }
    }
    let wanted = sites
        .values()
        .flatten()
        .filter_map(|site| {
            (!site.occupied)
                .then_some(site.literal?.enclosing)
                .flatten()
        })
        .collect::<BTreeSet<_>>();
    let mut hosts = BTreeMap::new();
    for entity in &document.entities {
        check_cancellation(cancellation)?;
        if wanted.contains(&entity.id) && hosts.insert(entity.id, entity).is_some() {
            return Err(FirstSliceError::Identity);
        }
        if let Some(source) = entity.evidence.source.as_ref()
            && let Some(site) = covering_site(&mut sites, source)
            && encloses(&site.body, source)
        {
            site.occupied = true;
        }
    }
    let parsers = sites
        .values()
        .flatten()
        .filter_map(|site| (!site.occupied).then_some(site.literal?.provenance))
        .collect::<BTreeSet<_>>();
    let mut provenance = BTreeMap::new();
    for parser in &document.provenance {
        check_cancellation(cancellation)?;
        if parsers.contains(&parser.id) && provenance.insert(parser.id, parser).is_some() {
            return Err(FirstSliceError::Identity);
        }
    }
    for site in sites.into_values().flatten().filter(|site| !site.occupied) {
        check_cancellation(cancellation)?;
        let Some(literal) = site.literal else {
            continue;
        };
        let Some(host) = literal.enclosing.and_then(|id| hosts.get(&id).copied()) else {
            continue;
        };
        let Some(parent) = provenance.get(&literal.provenance).copied() else {
            continue;
        };
        let full = site.snapshot.source_ref();
        if host.language != "typescript"
            || !host
                .evidence
                .source
                .as_ref()
                .is_some_and(|span| encloses(span, &site.quoted))
            || literal.evidence.source.as_ref() != Some(&site.quoted)
            || literal.syntactic_text_hash
                != content_hash(bytes_for(site.snapshot.bytes(), &range(&site.quoted)?)?)
            || derive_occurrence_record_id(literal).ok() != Some(literal.id)
            || parent.producer_kind != ProducerKind::Parser
            || parent.tier != AnalysisTier::TierD
            || parent.language != "typescript"
            || parent.input_sources.as_slice() != std::slice::from_ref(full)
            || !capture.compiler.input_sources.contains(full)
        {
            continue;
        }
        append_loop(&mut output, &capture, host, literal, site, analysis.ir())?;
    }
    Ok(output)
}

fn selected_sites<'a>(
    capture: &Capture<'a>,
    parser: &dyn StructuralPreflight,
    analysis: &AnalysisLimits,
    cancellation: &Cancellation,
    admission: &mut dyn FnMut(u64) -> Result<(), FirstSliceError>,
) -> Result<BTreeMap<FileId, Vec<Site<'a>>>, FirstSliceError> {
    type Witness = TypeScriptProgramVueTemplateWitness;
    let mut grouped = BTreeMap::<(&str, usize), (&Witness, usize)>::new();
    for program in &capture.result.programs {
        for row in program.vue_template_witnesses.iter().flatten() {
            check_cancellation(cancellation)?;
            let source = row
                .source
                .strip_prefix(PROJECT)
                .ok_or(FirstSliceError::Identity)?;
            let i = capture
                .request
                .sources
                .binary_search_by(|input| input.path.as_str().cmp(source))
                .map_err(|_| FirstSliceError::Identity)?;
            let bytes = capture.request.sources[i].text.as_bytes();
            let body = bytes_for(bytes, &(row.interior.start..row.interior.end))?;
            if !body.windows(5).any(|part| part == b"v-for")
                || !body.windows(4).any(|part| part == b":key")
            {
                continue;
            }
            let entry = grouped
                .entry((source, row.literal.start))
                .or_insert((row, 0));
            if entry.0 != row {
                return Err(FirstSliceError::Identity);
            }
            entry.1 += 1;
        }
    }
    if grouped.is_empty() {
        return Ok(BTreeMap::new());
    }

    admission(
        u64::try_from(analysis.max_reported_memory_bytes()).map_err(|_| FirstSliceError::Limits)?,
    )?;
    let mut sites = BTreeMap::<FileId, Vec<Site<'a>>>::new();
    for ((path, _), (row, observed)) in grouped {
        check_cancellation(cancellation)?;
        let i = capture
            .snapshots
            .binary_search_by(|snapshot| snapshot.path().as_str().cmp(path))
            .map_err(|_| FirstSliceError::Identity)?;
        let snapshot = &capture.snapshots[i];
        let source = snapshot.source_ref();
        let input = capture
            .request
            .sources
            .get(i)
            .ok_or(FirstSliceError::Identity)?;
        if input.path != path
            || input.file_id != source.span().file().to_string()
            || input.content_hash != source.content_hash().to_string()
            || input.text.as_bytes() != snapshot.bytes()
            || source.generation() != capture.review.context().generation
            || source.repository() != capture.review.context().repository
            || std::str::from_utf8(snapshot.bytes()).is_err()
        {
            continue;
        }
        let mut applicable = 0;
        for program in &capture.result.programs {
            for member in &program.source_files {
                check_cancellation(cancellation)?;
                if member.path == row.source {
                    if member.origin != TypeScriptProgramOrigin::Project
                        || member.file_id.as_deref() != Some(input.file_id.as_str())
                        || member.content_hash != input.content_hash
                    {
                        return Err(FirstSliceError::Identity);
                    }
                    applicable += 1;
                }
            }
        }
        if applicable != observed {
            continue;
        }
        let body = physical(source, &(row.interior.start..row.interior.end))?;
        let quoted = physical(source, &(row.literal.start..row.literal.end))?;
        let request = ParseRequest::new(
            snapshot.clone(),
            LanguageId::new("typescript").map_err(|_| FirstSliceError::Adapter)?,
            EncodingId::utf8(),
            Vec::new(),
            analysis,
        )
        .map_err(|_| FirstSliceError::Adapter)?;
        let parsed = parser.native_vue_keyed_loop(&request, &body, cancellation);
        check_cancellation(cancellation)?;
        let Some(loop_site) = parsed.map_err(|_| FirstSliceError::Adapter)? else {
            continue;
        };
        let frame = sites.entry(source.span().file()).or_default();
        if frame
            .last()
            .is_some_and(|site| site.quoted.span().end_byte() > quoted.span().start_byte())
            || loop_site.body != (row.interior.start..row.interior.end)
        {
            return Err(FirstSliceError::Identity);
        }
        frame.try_reserve(1).map_err(|_| FirstSliceError::Limits)?;
        frame.push(Site {
            snapshot,
            quoted,
            body,
            loop_site,
            literal: None,
            occupied: false,
        });
    }
    Ok(sites)
}

fn covering_site<'a, 'b>(
    sites: &'b mut BTreeMap<FileId, Vec<Site<'a>>>,
    source: &SourceRef,
) -> Option<&'b mut Site<'a>> {
    let span = source.span();
    let rows = sites.get_mut(&span.file())?;
    let index = rows.partition_point(|row| row.quoted.span().start_byte() <= span.start_byte());
    rows.get_mut(index.checked_sub(1)?)
        .filter(|row| encloses(&row.quoted, source))
}

fn encloses(outer: &SourceRef, inner: &SourceRef) -> bool {
    outer.repository() == inner.repository()
        && outer.generation() == inner.generation()
        && outer.content_hash() == inner.content_hash()
        && outer.span().file() == inner.span().file()
        && outer.span().start_byte() <= inner.span().start_byte()
        && inner.span().end_byte() <= outer.span().end_byte()
}

fn bytes_for<'a>(source: &'a [u8], span: &Range<usize>) -> Result<&'a [u8], FirstSliceError> {
    source.get(span.clone()).ok_or(FirstSliceError::Identity)
}

fn range(source: &SourceRef) -> Result<Range<usize>, FirstSliceError> {
    let span = source.span();
    Ok(
        usize::try_from(span.start_byte()).map_err(|_| FirstSliceError::Limits)?
            ..usize::try_from(span.end_byte()).map_err(|_| FirstSliceError::Limits)?,
    )
}

fn physical(full: &SourceRef, span: &Range<usize>) -> Result<SourceRef, FirstSliceError> {
    let bytes = SourceSpan::new(
        full.span().file(),
        u64::try_from(span.start).map_err(|_| FirstSliceError::Limits)?,
        u64::try_from(span.end).map_err(|_| FirstSliceError::Limits)?,
    )
    .map_err(|_| FirstSliceError::Identity)?;
    let source = SourceRef::new(
        full.repository(),
        full.generation(),
        bytes,
        full.content_hash(),
        None,
    );
    if encloses(full, &source) {
        Ok(source)
    } else {
        Err(FirstSliceError::Identity)
    }
}

fn append_loop(
    output: &mut NormalizedIrDocument,
    capture: &Capture<'_>,
    host: &EntityRecord,
    literal: &OccurrenceRecord,
    site: Site<'_>,
    limits: &IrLimits,
) -> Result<(), FirstSliceError> {
    let full = site.snapshot.source_ref();
    let raw = site.snapshot.bytes();
    let keyed = site.loop_site;
    let bounds = |outer: &Range<usize>, inner: &Range<usize>| {
        outer.start <= inner.start && inner.start < inner.end && inner.end <= outer.end
    };
    if !bounds(&keyed.body, &keyed.element)
        || !bounds(&keyed.element, &keyed.opening)
        || ![&keyed.tag, &keyed.alias, &keyed.key_receiver]
            .into_iter()
            .all(|span| bounds(&keyed.opening, span))
        || bytes_for(raw, &keyed.alias)? != bytes_for(raw, &keyed.key_receiver)?
        || keyed.alias.start < keyed.key_receiver.end && keyed.key_receiver.start < keyed.alias.end
    {
        return Err(FirstSliceError::Identity);
    }
    let mut parents = vec![
        FactRef::Fact(capture.compiler.id),
        FactRef::Fact(literal.id),
    ];
    parents.extend(capture.response.iter().map(|row| FactRef::Fact(row.id)));
    parents.sort_unstable();
    parents.dedup();
    if parents.len() > limits.max_nested_items_per_record {
        return Err(FirstSliceError::Limits);
    }
    let mut producer = ProvenanceRecord {
        id: FactId::from_bytes([0; 20]),
        repository: output.repository,
        generation: output.generation,
        producer_kind: ProducerKind::Rule,
        producer: ProducerIdentity::new(
            "rootlight-vue-template",
            "1",
            capture.compiler.build_context.digest(),
        )
        .map_err(|_| FirstSliceError::Identity)?,
        binary_digest: content_hash(RULE.as_bytes()),
        frontend_version: None,
        language: "vue".to_owned(),
        tier: AnalysisTier::TierB,
        build_context: capture.compiler.build_context,
        input_sources: vec![full.clone()],
        evidence_sources: vec![site.body.clone()],
        derivation_parents: parents,
        rule: Some(RULE.to_owned()),
    };
    producer.id = derive_provenance_record_id(&producer).map_err(|_| FirstSliceError::Identity)?;
    output.version = output
        .version
        .max(EntityKind::MarkupElement.minimum_ir_version());
    let proof = FactRef::Fact(literal.id);
    let element = physical(full, &keyed.element)?;
    let alias = physical(full, &keyed.alias)?;
    let receiver = physical(full, &keyed.key_receiver)?;
    let name =
        |span| std::str::from_utf8(bytes_for(raw, span)?).map_err(|_| FirstSliceError::Identity);
    let template = entity(
        &producer,
        host,
        EntityKind::Namespace,
        "html",
        "<vue-template>",
        site.body.clone(),
        vec![EntityFlag::Synthetic],
        proof,
        limits,
        output,
    )?;
    let loop_owner = entity(
        &producer,
        &template,
        EntityKind::MarkupElement,
        "html",
        name(&keyed.tag)?,
        element.clone(),
        Vec::new(),
        proof,
        limits,
        output,
    )?;
    let variable = entity(
        &producer,
        &loop_owner,
        EntityKind::Variable,
        "javascript",
        name(&keyed.alias)?,
        alias.clone(),
        Vec::new(),
        proof,
        limits,
        output,
    )?;
    let definition = occurrence(
        alias,
        OccurrenceRole::Definition,
        variable.id,
        &variable,
        "vue.v_for_alias.definition",
        &producer,
        raw,
        proof,
    )?;
    let reference = occurrence(
        receiver.clone(),
        OccurrenceRole::Reference,
        loop_owner.id,
        &variable,
        "vue.v_for_key_receiver.reference",
        &producer,
        raw,
        proof,
    )?;
    use RelationEndpoint::{Entity, Occurrence};
    use RelationPredicate::{Contains, Declares, DefinesAt, RefersTo};
    for (subject, predicate, object, source) in [
        (Entity(host.id), Contains, Entity(template.id), &site.body),
        (
            Entity(template.id),
            Contains,
            Entity(loop_owner.id),
            &element,
        ),
        (
            Entity(loop_owner.id),
            Contains,
            Entity(variable.id),
            &definition.source,
        ),
        (
            Entity(loop_owner.id),
            Declares,
            Entity(variable.id),
            &definition.source,
        ),
        (
            Entity(variable.id),
            DefinesAt,
            Occurrence(definition.id),
            &definition.source,
        ),
        (
            Occurrence(reference.id),
            RefersTo,
            Entity(variable.id),
            &receiver,
        ),
    ] {
        output.relations.push(relation(
            &producer, subject, predicate, object, source, proof,
        )?);
    }
    output.entities.extend([template, loop_owner, variable]);
    output.occurrences.extend([definition, reference]);
    output.provenance.push(producer);
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "the direct source and semantic identity have separate owners"
)]
fn entity(
    producer: &ProvenanceRecord,
    parent: &EntityRecord,
    kind: EntityKind,
    language: &str,
    name: &str,
    source: SourceRef,
    flags: Vec<EntityFlag>,
    proof: FactRef,
    limits: &IrLimits,
    output: &mut NormalizedIrDocument,
) -> Result<EntityRecord, FirstSliceError> {
    if parent
        .qualified_name
        .len()
        .checked_add(2)
        .and_then(|n| n.checked_add(name.len()))
        .is_none_or(|n| n > limits.max_string_bytes)
    {
        return Err(FirstSliceError::Limits);
    }
    let container = Some(ContainerRef::Entity(parent.id));
    let mut container_identity = vec![2];
    container_identity.extend_from_slice(parent.id.as_bytes());
    let mut signature_discriminator = source.span().start_byte().to_be_bytes().to_vec();
    signature_discriminator.extend_from_slice(&source.span().end_byte().to_be_bytes());
    let mut claim = SymbolIdentityClaim {
        symbol: SymbolId::from_bytes([0; 20]),
        repository: producer.repository,
        language: language.to_owned(),
        kind,
        container,
        container_identity,
        declared_identity: name.to_owned(),
        signature_discriminator,
        build_context_discriminator: producer.build_context.digest().as_bytes().to_vec(),
    };
    claim.symbol = claim.derived_symbol();
    output.extensions.push(
        new_symbol_identity_claim_envelope(
            &claim,
            producer.generation,
            producer.id,
            source.clone(),
        )
        .map_err(|_| FirstSliceError::Identity)?,
    );
    Ok(EntityRecord {
        id: claim.symbol,
        repository: producer.repository,
        generation: producer.generation,
        kind,
        language: claim.language,
        tier: producer.tier,
        canonical_name: claim.declared_identity,
        display_name: name.to_owned(),
        qualified_name: format!("{}::{name}", parent.qualified_name),
        container,
        visibility: EntityVisibility::Private,
        flags,
        provenance: producer.id,
        evidence: evidence(&source, proof),
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "a physical occurrence ties its source spelling, owner and target"
)]
fn occurrence(
    source: SourceRef,
    role: OccurrenceRole,
    owner: SymbolId,
    target: &EntityRecord,
    syntax: &str,
    producer: &ProvenanceRecord,
    bytes: &[u8],
    proof: FactRef,
) -> Result<OccurrenceRecord, FirstSliceError> {
    let start =
        usize::try_from(source.span().start_byte()).map_err(|_| FirstSliceError::Identity)?;
    let end = usize::try_from(source.span().end_byte()).map_err(|_| FirstSliceError::Identity)?;
    let mut record = OccurrenceRecord {
        id: FactId::from_bytes([0; 20]),
        repository: producer.repository,
        generation: producer.generation,
        file: source.span().file(),
        evidence: evidence(&source, proof),
        source,
        role,
        enclosing: Some(owner),
        target: OccurrenceTarget::Resolved { symbol: target.id },
        syntactic_text_hash: content_hash(bytes_for(bytes, &(start..end))?),
        syntax_kind: syntax.to_owned(),
        provenance: producer.id,
        confidence: confidence()?,
    };
    record.id = derive_occurrence_record_id(&record).map_err(|_| FirstSliceError::Identity)?;
    Ok(record)
}

fn confidence() -> Result<Confidence, FirstSliceError> {
    Confidence::new(1000).map_err(|_| FirstSliceError::Identity)
}

fn evidence(source: &SourceRef, proof: FactRef) -> FactEvidence {
    FactEvidence {
        source: Some(source.clone()),
        derivation: vec![proof],
    }
}

fn relation(
    producer: &ProvenanceRecord,
    subject: RelationEndpoint,
    predicate: RelationPredicate,
    object: RelationEndpoint,
    source: &SourceRef,
    proof: FactRef,
) -> Result<RelationRecord, FirstSliceError> {
    let mut record = RelationRecord {
        id: FactId::from_bytes([0; 20]),
        repository: producer.repository,
        generation: producer.generation,
        subject,
        predicate,
        object,
        confidence: confidence()?,
        evidence_kind: EvidenceKind::Derived,
        provenance: producer.id,
        evidence: evidence(source, proof),
    };
    record.id = derive_relation_record_id(&record).map_err(|_| FirstSliceError::Identity)?;
    Ok(record)
}
