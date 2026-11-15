//! Retain authored object-spread operations without inventing copied Fields.
//! The complete operand and native object remain source-owned; only a retained
//! operation envelope discharges its exact unavailable-member structural gap.

use rootlight_ir::{
    TypeScriptObjectSpread, TypeScriptObjectSpreadProperties, new_typescript_object_spread_envelope,
};

use super::*;

const SPREAD: &str = "typescript.source_object_spread.signature";
const OPERAND: &str = "typescript.source_object_spread_operand.signature";

pub(super) fn metadata(fact: &SyntaxFact) -> bool {
    matches!(fact.syntax_kind().as_str(), SPREAD | OPERAND)
}

pub(super) struct Output<'a> {
    pub(super) provenance: FactId,
    pub(super) entities: &'a BTreeMap<SymbolId, EntityRecord>,
    pub(super) occurrences: &'a BTreeMap<FactId, OccurrenceRecord>,
    pub(super) relations: &'a BTreeMap<FactId, RelationRecord>,
    pub(super) extensions: &'a mut BTreeMap<FactId, ExtensionEnvelope>,
    pub(super) extension_bytes: &'a mut usize,
    pub(super) skipped: &'a mut BTreeMap<FactId, SkippedRegion>,
}

fn child(fact: &SyntaxFact, parent: &SyntaxFact) -> bool {
    fact.parent() == Some(parent.local_id()) && parent.depth().checked_add(1) == Some(fact.depth())
}

fn trivia_prefix<'a>(
    mut text: &'a str,
    cancellation: &Cancellation,
) -> Result<Option<&'a str>, AdapterError> {
    while !text.is_empty() {
        cancellation.check()?;
        if let Some(after) = text.strip_prefix("/*") {
            text = after;
            loop {
                cancellation.check()?;
                if let Some(after) = text.strip_prefix("*/") {
                    text = after;
                    break;
                }
                let Some(ch) = text.chars().next() else {
                    return Ok(None);
                };
                text = &text[ch.len_utf8()..];
            }
        } else if let Some(after) = text.strip_prefix("//") {
            text = after;
            loop {
                cancellation.check()?;
                let Some(ch) = text.chars().next() else {
                    return Ok(None);
                };
                text = &text[ch.len_utf8()..];
                if matches!(ch, '\r' | '\n' | '\u{2028}' | '\u{2029}') {
                    break;
                }
            }
        } else {
            let Some(ch) = text.chars().next() else {
                return Ok(None);
            };
            if !ch.is_whitespace() && ch != '\u{feff}' {
                return Ok(Some(text));
            }
            text = &text[ch.len_utf8()..];
        }
    }
    Ok(Some(text))
}

fn complete_operand(
    lowering: &Lowering<'_, '_>,
    spread: &SyntaxFact,
    operand: &SyntaxFact,
    cancellation: &Cancellation,
) -> Result<bool, AdapterError> {
    if spread.kind() != SyntaxFactKind::Signature
        || operand.kind() != SyntaxFactKind::Signature
        || !child(operand, spread)
        || operand.span().file() != spread.span().file()
        || operand.span().start_byte() <= spread.span().start_byte()
        || operand.span().start_byte() >= operand.span().end_byte()
        || operand.span().end_byte() != spread.span().end_byte()
    {
        return Ok(false);
    }
    let prefix = SourceSpan::new(
        spread.span().file(),
        spread.span().start_byte(),
        operand.span().start_byte(),
    )
    .map_err(|_| provider_failure("typescript-object-spread-span"))?;
    let Some(prefix) = lowering.text_for_span(prefix)?.strip_prefix("...") else {
        return Ok(false);
    };
    if !trivia_prefix(prefix, cancellation)?.is_some_and(str::is_empty) {
        return Ok(false);
    }
    let text = lowering.text_for_span(operand.span())?;
    // A CST operand starts at syntax, not at trivia before it. This also rejects
    // a forged companion that expands backward into an ellipsis comment.
    Ok(!text.is_empty() && trivia_prefix(text, cancellation)? == Some(text))
}

pub(super) fn retain(
    lowering: &Lowering<'_, '_>,
    materialized: &HashMap<u64, MaterializedEntity>,
    output: Output<'_>,
    cancellation: &Cancellation,
) -> Result<(), AdapterError> {
    if lowering.request.language().as_str() != "typescript"
        || !lowering.request.included_ranges().is_empty()
        || lowering.parse_output.report().coverage().status() == CoverageStatus::Unknown
    {
        return Ok(());
    }
    let mut ids = HashMap::new();
    let mut spreads = BTreeMap::new();
    let mut operands = HashMap::new();
    let mut unavailable = HashMap::new();
    for (index, fact) in lowering.coordinates.facts().iter().enumerate() {
        check_periodically(index, cancellation)?;
        ids.entry(fact.local_id())
            .and_modify(|value| *value = None)
            .or_insert(Some(fact));
        if fact.syntax_kind().as_str() == SPREAD {
            spreads
                .entry(fact.span())
                .and_modify(|value| *value = None)
                .or_insert(Some(fact));
        } else if fact.syntax_kind().as_str() == OPERAND
            && let Some(parent) = fact.parent()
        {
            operands
                .entry(parent)
                .and_modify(|value| *value = None)
                .or_insert(Some(fact));
        } else if typescript_object_fields::unavailable(fact)
            && let Some(parent) = fact.parent()
        {
            unavailable
                .entry((fact.span(), parent))
                .and_modify(|value| *value = None)
                .or_insert(Some(fact));
        }
    }
    let mut definitions = HashMap::new();
    for (index, occurrence) in output.occurrences.values().enumerate() {
        check_periodically(index, cancellation)?;
        if occurrence.role == OccurrenceRole::Definition
            && let OccurrenceTarget::Resolved { symbol } = occurrence.target
        {
            definitions
                .entry(symbol)
                .and_modify(|value| *value = None)
                .or_insert(Some(occurrence));
        }
    }
    let mut containment = HashMap::new();
    for (index, relation) in output.relations.values().enumerate() {
        check_periodically(index, cancellation)?;
        if relation.predicate == RelationPredicate::Contains
            && relation.subject == RelationEndpoint::File(lowering.full_source.span().file())
            && let RelationEndpoint::Entity(object) = relation.object
        {
            containment
                .entry(object)
                .and_modify(|value| *value = None)
                .or_insert(Some(relation));
        }
    }
    let mut gaps = HashMap::new();
    for (index, gap) in output.skipped.values().enumerate() {
        check_periodically(index, cancellation)?;
        if gap.domain == FactDomain::Entities
            && gap.reason == SkippedRegionReason::UnsupportedConstruct
            && gap.detail == typescript_object_fields::MEMBER_GAP
            && gap.provenance == output.provenance
            && gap.evidence.source.as_ref() == Some(&gap.source)
        {
            gaps.entry(gap.source.span())
                .and_modify(|value| *value = None)
                .or_insert(Some(gap.id));
        }
    }
    for spread in spreads.into_values().flatten() {
        cancellation.check()?;
        let Some(operand) = operands.get(&spread.local_id()).copied().flatten() else {
            continue;
        };
        let Some(owner) = spread
            .parent()
            .and_then(|id| ids.get(&id))
            .copied()
            .flatten()
        else {
            continue;
        };
        let Some(unavailable) = unavailable
            .get(&(spread.span(), owner.local_id()))
            .copied()
            .flatten()
        else {
            continue;
        };
        if !typescript_object_fields::shape(owner)
            || !child(spread, owner)
            || unavailable.kind() != SyntaxFactKind::Signature
            || !child(unavailable, owner)
            || !typescript_type_shapes::contains(owner.span(), spread.span())
            || owner.span().start_byte() >= spread.span().start_byte()
            || spread.span().end_byte() >= owner.span().end_byte()
            || !complete_operand(lowering, spread, operand, cancellation)?
        {
            continue;
        }
        let Some(object) = materialized.get(&owner.local_id()) else {
            continue;
        };
        let source = lowering.source_for_span(spread.span())?;
        let object_source = lowering.source_for_span(owner.span())?;
        let Some(definition) = definitions.get(&object.record.id).copied().flatten() else {
            continue;
        };
        let Some(containment) = containment.get(&object.record.id).copied().flatten() else {
            continue;
        };
        let Some(gap) = gaps.get(&source.span()).copied().flatten() else {
            continue;
        };
        if object.record.kind != EntityKind::Struct
            || object.record.language != "typescript"
            || object.record.tier != AnalysisTier::TierD
            || object.record.canonical_name != typescript_object_fields::NAME
            || object.record.flags != [EntityFlag::Synthetic]
            || object.record.repository != source.repository()
            || object.record.generation != source.generation()
            || object.record.provenance != output.provenance
            || object.record.evidence.source.as_ref() != Some(&object_source)
            || object.record.container != Some(ContainerRef::File(source.span().file()))
            || object.direct_parent != ContainerRef::File(source.span().file())
            || object.definition_local_id != Some(owner.local_id())
            || output.entities.get(&object.record.id) != Some(&object.record)
            || definition.source != object_source
            || definition.syntax_kind != typescript_object_fields::DEFINITION
            || definition.enclosing.is_some()
            || definition.provenance != output.provenance
            || definition.confidence != confidence(SYNTAX_CONFIDENCE)?
            || definition.evidence.source.as_ref() != Some(&object_source)
            || containment.provenance != output.provenance
            || containment.evidence_kind != EvidenceKind::Syntax
            || containment.confidence != confidence(CONTAINMENT_CONFIDENCE)?
            || containment.evidence.source.as_ref() != Some(&object_source)
            || output
                .skipped
                .get(&gap)
                .is_none_or(|gap| gap.source != source)
        {
            continue;
        }
        let claim = new_symbol_identity_claim_envelope(
            &object.identity_claim,
            lowering.full_source.generation(),
            output.provenance,
            object_source,
        )
        .map_err(|_| provider_failure("typescript-object-spread-claim"))?;
        if output.extensions.get(&claim.id) != Some(&claim) {
            continue;
        }
        let payload = TypeScriptObjectSpread {
            object: object.record.id,
            operand: lowering.coordinates.physical(operand.span())?,
            properties: TypeScriptObjectSpreadProperties::Unexpanded,
        };
        let Ok(envelope) = new_typescript_object_spread_envelope(
            lowering.full_source.repository(),
            lowering.full_source.generation(),
            output.provenance,
            source,
            &payload,
        ) else {
            continue;
        };
        if insert_optional_extension(
            envelope,
            output.extensions,
            output.extension_bytes,
            lowering.request.limits().ir(),
        )? {
            output.skipped.remove(&gap);
        } else {
            let gap = lowering.skipped_region(
                spread.span(),
                FactDomain::Extensions,
                SkippedRegionReason::ResourceLimit,
                "typescript-object-spread-resource-limit",
                output.provenance,
            )?;
            insert_skipped_region(
                output.skipped,
                gap,
                lowering.request.limits().ir().max_skipped_regions,
                cancellation,
            )?;
        }
    }
    cancellation.check()?;
    Ok(())
}
