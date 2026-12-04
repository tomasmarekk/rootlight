//! Link a written Python call to an import recovered in the same generation.

use super::*;
use rootlight_ir::{EvidenceKind, RelationEndpoint, RelationPredicate, RelationRecord, SourceSpan};

const CALL: &str = "python.from_import_call.call";
const READ: &str = "python.from_import_value_read.reference";
const REFERENCE: &str = "python.from_import_read.reference";
const DECLARATION: &str = "python.module_context_variable_name.definition";
const IMPORT: &str = "python.import_binding.reference";

pub(super) struct RecoveredCall {
    pub(super) target: SymbolId,
    pub(super) retains_site_edge: bool,
}

pub(super) fn call(site: &OccurrenceRecord) -> bool {
    site.role == OccurrenceRole::CallSite && site.syntax_kind == CALL
}

fn target(site: &OccurrenceRecord) -> Option<SymbolId> {
    match site.target {
        OccurrenceTarget::Resolved { symbol } => Some(symbol),
        _ => None,
    }
}

fn one<K: Ord, V>(entries: &mut BTreeMap<K, Option<V>>, key: K, value: V) {
    entries
        .entry(key)
        .and_modify(|previous| *previous = None)
        .or_insert(Some(value));
}

fn owned_project_site(
    site: &OccurrenceRecord,
    files: &BTreeMap<FileId, &FileRecord>,
    provenance: &BTreeMap<FactId, &ProvenanceRecord>,
) -> bool {
    let Some(file) = files
        .get(&site.file)
        .filter(|file| file.language == "python")
    else {
        return false;
    };
    site.source.span().file() == file.id
        && site.source.span().end_byte() <= file.byte_length
        && site.source.content_hash() == file.content_hash
        && site.source.repository() == file.repository
        && site.source.generation() == file.generation
        && site.evidence.source.as_ref() == Some(&site.source)
        && provenance.get(&site.provenance).is_some_and(|producer| {
            producer.language == "python"
                && producer.tier == AnalysisTier::TierB
                && producer.producer.name() == "rootlight-project-semantics"
                && producer.producer_kind == ProducerKind::Derivation
        })
}

pub(super) fn targets(
    occurrences: &[OccurrenceRecord],
    relations: &[RelationRecord],
    entities: &BTreeMap<SymbolId, &EntityRecord>,
    files: &BTreeMap<FileId, &FileRecord>,
    provenance: &BTreeMap<FactId, &ProvenanceRecord>,
    cancel: &Cancellation,
) -> Result<BTreeMap<FactId, RecoveredCall>, ResolutionError> {
    if !files.values().any(|file| file.language == "python") {
        return Ok(BTreeMap::new());
    }
    let mut unresolved = Vec::new();
    for site in occurrences {
        cancel.check()?;
        if call(site)
            && matches!(site.target, OccurrenceTarget::Unresolved { .. })
            && owned_project_site(site, files, provenance)
        {
            unresolved.push(site);
        }
    }
    if unresolved.is_empty() {
        return Ok(BTreeMap::new());
    }
    let mut selected = BTreeMap::new();
    let mut uses = BTreeMap::<(SourceSpan, OccurrenceRole), Option<&OccurrenceRecord>>::new();
    let mut definitions = BTreeMap::<SymbolId, Option<&OccurrenceRecord>>::new();
    for site in occurrences {
        cancel.check()?;
        match (site.role, site.syntax_kind.as_str()) {
            (OccurrenceRole::Read, READ)
            | (OccurrenceRole::Reference, REFERENCE)
            | (OccurrenceRole::ImportUse, IMPORT)
                if owned_project_site(site, files, provenance) =>
            {
                one(&mut uses, (site.source.span(), site.role), site);
            }
            (OccurrenceRole::Definition, DECLARATION)
                if owned_project_site(site, files, provenance) =>
            {
                if let Some(symbol) = target(site) {
                    one(&mut definitions, symbol, site);
                }
            }
            _ => {}
        }
    }
    for site in unresolved {
        cancel.check()?;
        let span = site.source.span();
        let (Some(Some(read)), Some(Some(reference))) = (
            uses.get(&(span, OccurrenceRole::Read)),
            uses.get(&(span, OccurrenceRole::Reference)),
        ) else {
            continue;
        };
        let Some(alias) = target(read).filter(|alias| Some(*alias) == target(reference)) else {
            continue;
        };
        if [read, reference].into_iter().any(|effect| {
            effect.source != site.source
                || effect.enclosing != site.enclosing
                || effect.provenance != site.provenance
                || effect.syntactic_text_hash != site.syntactic_text_hash
        }) {
            continue;
        }
        let Some(Some(declaration)) = definitions.get(&alias) else {
            continue;
        };
        let Some(entity) = entities.get(&alias).filter(|entity| {
            entity.kind == EntityKind::Variable
                && entity.language == "python"
                && entity.evidence.source.as_ref() == Some(&declaration.source)
        }) else {
            continue;
        };
        let Some(ContainerRef::Entity(module)) = entity.container else {
            continue;
        };
        let Some(Some(import)) = uses.get(&(declaration.source.span(), OccurrenceRole::ImportUse))
        else {
            continue;
        };
        if declaration.file != site.file
            || declaration.source.span().end_byte() > span.start_byte()
            || declaration.syntactic_text_hash != site.syntactic_text_hash
            || import.source != declaration.source
            || import.enclosing != Some(module)
            || !entities.get(&module).is_some_and(|owner| {
                owner.kind == EntityKind::Module
                    && owner.language == "python"
                    && entity_source_file(owner) == Some(site.file)
            })
        {
            continue;
        }
        let Some(provider) = target(import)
            .and_then(|symbol| entities.get(&symbol))
            .filter(|entity| {
                entity.language == "python"
                    && matches!(entity.kind, EntityKind::Function | EntityKind::Class)
                    && entity_source_file(entity).is_some_and(|file| file != site.file)
            })
        else {
            continue;
        };
        selected.insert(
            site.id,
            (
                site,
                RecoveredCall {
                    target: provider.id,
                    retains_site_edge: false,
                },
            ),
        );
    }

    // Supplemental project output can already carry the exact call relation
    // for a module-level site. Remapping the occurrence preserves that edge.
    if !selected.is_empty() {
        for relation in relations {
            cancel.check()?;
            if relation.predicate == RelationPredicate::Calls
                && let RelationEndpoint::Occurrence(id) = relation.subject
                && let Some((site, recovery)) = selected.get_mut(&id)
                && relation.object == RelationEndpoint::Entity(recovery.target)
                && relation.provenance == site.provenance
                && relation.evidence_kind == EvidenceKind::Derived
                && relation.evidence.source.as_ref() == Some(&site.source)
            {
                recovery.retains_site_edge = true;
            }
        }
    }
    Ok(selected
        .into_iter()
        .map(|(id, (_, call))| (id, call))
        .collect())
}

pub(super) fn decision(
    occurrence: &OccurrenceRecord,
    symbol: SymbolId,
) -> Result<ResolutionDecision, ResolutionError> {
    let score = confidence(950)?;
    Ok(ResolutionDecision {
        occurrence: occurrence.id,
        outcome: ResolutionOutcome::Resolved {
            symbol,
            confidence: score,
        },
        explanation: ResolutionExplanation {
            rule: ResolutionRule::Import,
            provider_name: RESOLVER_PROVIDER_NAME,
            provider_version: RESOLVER_PROVIDER_VERSION,
            candidates: vec![CandidateExplanation {
                symbol,
                score,
                positive_signals: vec![
                    ResolutionSignal::ImportableDeclaration,
                    ResolutionSignal::CompatibleKind,
                ],
                penalties: Vec::new(),
            }],
            rejected_candidates: Vec::new(),
            rejected_total: 0,
            completeness_assumptions: vec![
                CompletenessAssumption::ValidatedNormalizedDocument,
                CompletenessAssumption::SingleGeneration,
                CompletenessAssumption::NoRepositoryExecution,
            ],
        },
    })
}
