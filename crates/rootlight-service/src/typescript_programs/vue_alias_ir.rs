//! Source-backed IR for written markup and lexical bindings in approved Vue templates.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use rootlight_adapter_sdk::{AnalysisLimits, GenerationBoundSnapshot, ParseRequest};
use rootlight_adapter_treesitter::{
    NativeVueAliasUse, NativeVueLoopBindings, NativeVueMarkupElement, NativeVueTemplateStructure,
};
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
const RULE: &str = "vue.template/1";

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
    structure: NativeVueTemplateStructure,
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

    // Find exact literal anchors and collisions in a single generation traversal.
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
        append_template(
            &mut output,
            &capture,
            host,
            literal,
            site,
            analysis.ir(),
            cancellation,
        )?;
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
            if !body.contains(&b'<') {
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
    let mut membership = grouped
        .keys()
        .map(|(path, _)| (*path, 0_usize))
        .collect::<BTreeMap<_, _>>();
    for program in &capture.result.programs {
        for member in &program.source_files {
            check_cancellation(cancellation)?;
            let Some(path) = member.path.strip_prefix(PROJECT) else {
                continue;
            };
            let Some(count) = membership.get_mut(path) else {
                continue;
            };
            let index = capture
                .request
                .sources
                .binary_search_by(|input| input.path.as_str().cmp(path))
                .map_err(|_| FirstSliceError::Identity)?;
            let input = &capture.request.sources[index];
            if member.origin != TypeScriptProgramOrigin::Project
                || member.file_id.as_deref() != Some(input.file_id.as_str())
                || member.content_hash != input.content_hash
            {
                return Err(FirstSliceError::Identity);
            }
            *count += 1;
        }
    }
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
        if membership.get(path) != Some(&observed) {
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
        let parsed = parser.native_vue_template_structure(&request, &body, cancellation);
        check_cancellation(cancellation)?;
        let Some(structure) = parsed.map_err(|_| FirstSliceError::Adapter)? else {
            continue;
        };
        let frame = sites.entry(source.span().file()).or_default();
        if frame
            .last()
            .is_some_and(|site| site.quoted.span().end_byte() > quoted.span().start_byte())
            || structure.body != (row.interior.start..row.interior.end)
            || structure.elements.is_empty()
        {
            return Err(FirstSliceError::Identity);
        }
        frame.try_reserve(1).map_err(|_| FirstSliceError::Limits)?;
        frame.push(Site {
            snapshot,
            quoted,
            body,
            structure,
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

fn append_template(
    output: &mut NormalizedIrDocument,
    capture: &Capture<'_>,
    host: &EntityRecord,
    literal: &OccurrenceRecord,
    site: Site<'_>,
    limits: &IrLimits,
    cancellation: &Cancellation,
) -> Result<(), FirstSliceError> {
    let full = site.snapshot.source_ref();
    check_output_budget(output, &site.structure, limits)?;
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
            "3",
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
        .max(EntityKind::MarkupElement.minimum_ir_version())
        .max(EntityKind::MarkupAttribute.minimum_ir_version());
    let proof = FactRef::Fact(literal.id);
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
    let mut projection = TemplateProjection {
        output,
        producer,
        full,
        raw: site.snapshot.bytes(),
        proof,
        limits,
    };
    projection.contains(host.id, template.id, &site.body)?;
    let mut active: Vec<(Range<usize>, EntityRecord)> = Vec::new();
    let mut previous_start = None;
    let mut references = BTreeSet::new();
    let mut loops = site.structure.loops.into_iter().peekable();
    for written in site.structure.elements {
        check_cancellation(cancellation)?;
        if !bounds(&site.structure.body, &written.element)
            || previous_start.is_some_and(|start| start >= written.element.start)
            || !bounds(&written.element, &written.tag)
        {
            return Err(FirstSliceError::Identity);
        }
        previous_start = Some(written.element.start);
        while active
            .last()
            .is_some_and(|(span, _)| span.end <= written.element.start)
        {
            let (_, completed) = active.pop().ok_or(FirstSliceError::Identity)?;
            projection.output.entities.push(completed);
        }
        let parent = match active.last() {
            Some((span, parent)) if bounds(span, &written.element) => parent,
            Some(_) => return Err(FirstSliceError::Identity),
            None => &template,
        };
        let owner = projection.append_markup(parent, &written, cancellation)?;
        if loops
            .peek()
            .is_some_and(|binding| binding.element.start <= written.element.start)
        {
            let bindings = loops.next().ok_or(FirstSliceError::Identity)?;
            projection.append_loop(&owner, &written, &bindings, &mut references, cancellation)?;
        }
        active.push((written.element, owner));
    }
    if loops.next().is_some() {
        return Err(FirstSliceError::Identity);
    }
    projection
        .output
        .entities
        .extend(active.into_iter().map(|(_, entity)| entity));
    projection.output.entities.push(template);
    projection.output.provenance.push(projection.producer);
    Ok(())
}

fn bounds(outer: &Range<usize>, inner: &Range<usize>) -> bool {
    outer.start <= inner.start && inner.start < inner.end && inner.end <= outer.end
}

fn check_output_budget(
    output: &NormalizedIrDocument,
    structure: &NativeVueTemplateStructure,
    limits: &IrLimits,
) -> Result<(), FirstSliceError> {
    let mut entities = 1_usize;
    let mut occurrences = 0_usize;
    let mut relations = 1_usize;
    for row in &structure.elements {
        let written = row.attributes.len().saturating_add(1);
        entities = entities.saturating_add(written);
        occurrences = occurrences.saturating_add(written);
        relations = relations.saturating_add(written.saturating_mul(3));
    }
    for bindings in &structure.loops {
        let definitions = bindings.definitions.len();
        let references = bindings.references.len();
        entities = entities.saturating_add(definitions);
        occurrences = occurrences
            .saturating_add(definitions)
            .saturating_add(references);
        relations = relations
            .saturating_add(definitions.saturating_mul(3))
            .saturating_add(references);
    }
    let counts = [
        (output.entities.len(), entities, limits.max_entities),
        (
            output.occurrences.len(),
            occurrences,
            limits.max_occurrences,
        ),
        (output.relations.len(), relations, limits.max_relations),
        (output.extensions.len(), entities, limits.max_extensions),
        (output.provenance.len(), 1, limits.max_provenance_records),
    ];
    let total = counts
        .into_iter()
        .try_fold(0_usize, |total, (current, added, limit)| {
            let next = current.checked_add(added).filter(|next| *next <= limit)?;
            total.checked_add(next)
        });
    if total.is_none_or(|total| total > limits.max_total_records) {
        return Err(FirstSliceError::Limits);
    }
    Ok(())
}

struct TemplateProjection<'a> {
    output: &'a mut NormalizedIrDocument,
    producer: ProvenanceRecord,
    full: &'a SourceRef,
    raw: &'a [u8],
    proof: FactRef,
    limits: &'a IrLimits,
}

impl TemplateProjection<'_> {
    fn append_markup(
        &mut self,
        parent: &EntityRecord,
        written: &NativeVueMarkupElement,
        cancellation: &Cancellation,
    ) -> Result<EntityRecord, FirstSliceError> {
        let owner = self.declaration(
            parent,
            EntityKind::MarkupElement,
            &written.element,
            &written.tag,
        )?;
        let mut after = written.tag.end;
        for attribute in &written.attributes {
            check_cancellation(cancellation)?;
            if !bounds(&written.element, &attribute.attribute) || attribute.attribute.start < after
            {
                return Err(FirstSliceError::Identity);
            }
            let entity = self.declaration(
                &owner,
                EntityKind::MarkupAttribute,
                &attribute.attribute,
                &attribute.name,
            )?;
            self.output.entities.push(entity);
            after = attribute.attribute.end;
        }
        Ok(owner)
    }

    fn append_loop(
        &mut self,
        owner: &EntityRecord,
        written: &NativeVueMarkupElement,
        bindings: &NativeVueLoopBindings,
        tokens: &mut BTreeSet<(usize, usize)>,
        cancellation: &Cancellation,
    ) -> Result<(), FirstSliceError> {
        if bindings.element != written.element
            || bindings.tag != written.tag
            || !bounds(&bindings.element, &bindings.opening)
            || bindings.element.start != bindings.opening.start
            || !bounds(&bindings.opening, &bindings.tag)
            || bindings.definitions.is_empty()
        {
            return Err(FirstSliceError::Identity);
        }
        let mut variables = BTreeMap::new();
        let mut previous_end = bindings.tag.end;
        for span in &bindings.definitions {
            check_cancellation(cancellation)?;
            if !bounds(&bindings.opening, span) || span.start < previous_end {
                return Err(FirstSliceError::Identity);
            }
            previous_end = span.end;
            let variable = self.declaration(owner, EntityKind::Variable, span, span)?;
            variables.insert((span.start, span.end), variable.id);
            self.output.entities.push(variable);
        }
        for reference in &bindings.references {
            check_cancellation(cancellation)?;
            let token = &reference.token;
            let target = &reference.target;
            let symbol = variables
                .get(&(target.start, target.end))
                .ok_or(FirstSliceError::Identity)?;
            if !bounds(&bindings.element, token)
                || token.start < target.end && target.start < token.end
                || bytes_for(self.raw, token)? != bytes_for(self.raw, target)?
                || !tokens.insert((token.start, token.end))
            {
                return Err(FirstSliceError::Identity);
            }
            let syntax = match reference.kind {
                NativeVueAliasUse::Collection => "vue.v_for_collection.reference",
                NativeVueAliasUse::Key => "vue.v_for_key_receiver.reference",
                NativeVueAliasUse::Condition => "vue.v_for_condition.reference",
                NativeVueAliasUse::Interpolation => "vue.v_for_interpolation.reference",
            };
            let row = occurrence(
                physical(self.full, token)?,
                OccurrenceRole::Reference,
                owner.id,
                *symbol,
                syntax,
                &self.producer,
                self.raw,
                self.proof,
            )?;
            self.add_relation(
                RelationEndpoint::Occurrence(row.id),
                RelationPredicate::RefersTo,
                RelationEndpoint::Entity(*symbol),
                &row.source,
            )?;
            self.output.occurrences.push(row);
        }
        Ok(())
    }

    fn declaration(
        &mut self,
        parent: &EntityRecord,
        kind: EntityKind,
        span: &Range<usize>,
        name_span: &Range<usize>,
    ) -> Result<EntityRecord, FirstSliceError> {
        if !bounds(span, name_span) {
            return Err(FirstSliceError::Identity);
        }
        let (language, syntax) = match kind {
            EntityKind::MarkupElement => ("html", "vue.template_tag.definition"),
            EntityKind::MarkupAttribute => ("html", "vue.template_attribute.definition"),
            EntityKind::Variable => ("javascript", "vue.v_for_alias.definition"),
            _ => return Err(FirstSliceError::Identity),
        };
        let source = physical(self.full, span)?;
        let token = physical(self.full, name_span)?;
        let name = std::str::from_utf8(bytes_for(self.raw, name_span)?)
            .map_err(|_| FirstSliceError::Identity)?;
        let entity = entity(
            &self.producer,
            parent,
            kind,
            language,
            name,
            source.clone(),
            Vec::new(),
            self.proof,
            self.limits,
            self.output,
        )?;
        let definition = occurrence(
            token,
            OccurrenceRole::Definition,
            entity.id,
            entity.id,
            syntax,
            &self.producer,
            self.raw,
            self.proof,
        )?;
        self.contains(parent.id, entity.id, &source)?;
        self.add_relation(
            RelationEndpoint::Entity(parent.id),
            RelationPredicate::Declares,
            RelationEndpoint::Entity(entity.id),
            &definition.source,
        )?;
        self.add_relation(
            RelationEndpoint::Entity(entity.id),
            RelationPredicate::DefinesAt,
            RelationEndpoint::Occurrence(definition.id),
            &definition.source,
        )?;
        self.output.occurrences.push(definition);
        Ok(entity)
    }

    fn contains(
        &mut self,
        parent: SymbolId,
        child: SymbolId,
        source: &SourceRef,
    ) -> Result<(), FirstSliceError> {
        self.add_relation(
            RelationEndpoint::Entity(parent),
            RelationPredicate::Contains,
            RelationEndpoint::Entity(child),
            source,
        )
    }

    fn add_relation(
        &mut self,
        subject: RelationEndpoint,
        predicate: RelationPredicate,
        object: RelationEndpoint,
        source: &SourceRef,
    ) -> Result<(), FirstSliceError> {
        self.output.relations.push(relation(
            &self.producer,
            subject,
            predicate,
            object,
            source,
            self.proof,
        )?);
        Ok(())
    }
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
    target: SymbolId,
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
        target: OccurrenceTarget::Resolved { symbol: target },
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
