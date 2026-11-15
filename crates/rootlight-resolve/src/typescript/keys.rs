//! Imported computed keys require an already admitted compiler-module selection.
//! The proof selects a declared unique symbol, preserving the Field's source
//! identity and the Reference's lexical owner; it grants no other name binding.

use rootlight_ir::{
    EntityFlag, FactRef, OccurrenceTarget, SourceRef, TypeScriptCompilerKey,
    decode_typescript_compiler_key_envelope, decode_typescript_compiler_module_envelope,
};

use super::*;

pub(crate) struct KeyProof<'a> {
    pub(crate) envelope: &'a ExtensionEnvelope,
    pub(crate) module: &'a ExtensionEnvelope,
    pub(crate) native_import: &'a ExtensionEnvelope,
    pub(crate) field: &'a EntityRecord,
    pub(crate) definition: OccurrenceRecord,
    pub(crate) target: &'a EntityRecord,
    pub(crate) target_definition: OccurrenceRecord,
    pub(crate) reference: OccurrenceRecord,
    pub(crate) certificate: TypeScriptCompilerKey,
}

pub(super) fn build<'a>(
    index: &mut TypeScriptIndex<'a>,
    files: &BTreeMap<FileId, &'a FileRecord>,
    entities: &BTreeMap<SymbolId, &'a EntityRecord>,
    provenance: &BTreeMap<FactId, &'a ProvenanceRecord>,
    extensions: &'a [ExtensionEnvelope],
    occurrences: &[OccurrenceRecord],
    cancellation: &Cancellation,
) -> Result<(), ResolutionError> {
    if !extensions
        .iter()
        .any(|e| e.namespace == rootlight_ir::TYPESCRIPT_COMPILER_KEY_NAMESPACE)
    {
        return Ok(());
    }
    let mut definitions = BTreeMap::new();
    let mut references = BTreeMap::new();
    for occurrence in occurrences {
        cancellation.check()?;
        index.charge(1)?;
        if occurrence.role == OccurrenceRole::Definition
            && let OccurrenceTarget::Resolved { symbol } = occurrence.target
        {
            definitions
                .entry(symbol)
                .and_modify(|entry| *entry = None)
                .or_insert(Some(occurrence));
        }
        if occurrence.role == OccurrenceRole::Reference && occurrence.syntax_kind == KEY_REFERENCE {
            references
                .entry(occurrence.source.span())
                .and_modify(|entry| *entry = None)
                .or_insert(Some(occurrence));
        }
    }
    let mut properties = BTreeMap::new();
    let mut claims = BTreeMap::new();
    for envelope in extensions {
        cancellation.check()?;
        index.charge(1)?;
        if envelope.namespace == rootlight_ir::TYPESCRIPT_COMPILER_KEY_NAMESPACE
            && let Some(source) = &envelope.evidence.source
        {
            properties
                .entry(source.span())
                .and_modify(|entry| *entry = false)
                .or_insert(true);
        }
        if envelope.namespace == rootlight_ir::SYMBOL_IDENTITY_CLAIM_NAMESPACE
            && let [FactRef::Entity(symbol)] = envelope.evidence.derivation.as_slice()
        {
            claims
                .entry(*symbol)
                .and_modify(|entry| *entry = None)
                .or_insert(Some(envelope));
        }
    }
    for envelope in extensions
        .iter()
        .filter(|e| e.namespace == rootlight_ir::TYPESCRIPT_COMPILER_KEY_NAMESPACE)
    {
        cancellation.check()?;
        index.charge(1 + envelope.payload.len().div_ceil(4096))?;
        let Ok(certificate) = decode_typescript_compiler_key_envelope(envelope) else {
            continue;
        };
        let span = certificate.key_use;
        let proof = (|| {
            let full = envelope.evidence.source.as_ref()?;
            if properties.get(&full.span()) != Some(&true) || !current(full, files) {
                return None;
            }
            let selected = index
                .compiler
                .get(&certificate.import_statement.span())?
                .as_ref()?;
            let module = selected.evidence.envelope;
            let module_proof = decode_typescript_compiler_module_envelope(module).ok()?;
            let native_import = index
                .imports
                .get(&certificate.import_statement.span())?
                .as_ref()
                .copied()?;
            if module.id != certificate.module_proof
                || module.provenance != envelope.provenance
                || module.repository != envelope.repository
                || module.generation != envelope.generation
                || module.evidence.source.as_ref() != Some(&certificate.import_statement)
                || native_import.evidence.source.as_ref() != Some(&certificate.import_statement)
                || !contains(
                    &certificate.import_specifier,
                    &certificate.import_local_name,
                )
                || !contains(
                    &certificate.import_specifier,
                    &certificate.imported_name_span,
                )
                || module_proof.target.span().file() != certificate.declaration.span().file()
                || module_proof
                    .profiles
                    .iter()
                    .map(|p| p.id.as_str())
                    .collect::<Vec<_>>()
                    != certificate
                        .profiles
                        .iter()
                        .map(String::as_str)
                        .collect::<Vec<_>>()
            {
                return None;
            }
            for source in [
                &certificate.import_statement,
                &certificate.import_specifier,
                &certificate.import_local_name,
                &certificate.imported_name_span,
                &certificate.declaration,
                &certificate.declaration_name,
                &certificate.unique_symbol_annotation,
            ] {
                if !current(source, files) {
                    return None;
                }
            }
            let field = *entities.get(&certificate.field)?;
            let target = *entities.get(&certificate.target)?;
            let definition = definitions.get(&field.id)?.as_ref().copied()?;
            let target_definition = definitions.get(&target.id)?.as_ref().copied()?;
            let reference = references.get(&span)?.as_ref().copied()?;
            let field_source = field.evidence.source.as_ref()?;
            let target_source = target.evidence.source.as_ref()?;
            if !entity_current(field, files, provenance)
                || !entity_current(target, files, provenance)
                || field.kind != EntityKind::Field
                || field.flags != [EntityFlag::Synthetic]
                || field.canonical_name != "<computed-property>"
                || field_source != full
                || definition.syntax_kind != "typescript.computed_source_field.definition"
                || definition.source.span() != certificate.bracketed_name
                || !own_definition(definition, field, files)
                || target.kind != EntityKind::Variable
                || target.flags.contains(&EntityFlag::Synthetic)
                || target.container != Some(ContainerRef::Entity(selected.target.id))
                || target.canonical_name != certificate.imported_name
                || !contains(&certificate.declaration, target_source)
                || !contains(target_source, &certificate.declaration_name)
                || target_definition.syntax_kind != "typescript.identifier.definition"
                || target_definition.source != certificate.declaration_name
                || target_definition.syntactic_text_hash
                    != rootlight_ids::content_hash(certificate.imported_name.as_bytes())
                || !own_definition(target_definition, target, files)
                || reference.source.span() != certificate.key_use
                || !current(&reference.source, files)
                || reference.evidence.source.as_ref() != Some(&reference.source)
                || reference.syntactic_text_hash
                    != rootlight_ids::content_hash(certificate.local_name.as_bytes())
                || reference.repository != field.repository
                || reference.generation != field.generation
                || reference.file != full.span().file()
                || !provenance.get(&reference.provenance).is_some_and(|p| {
                    p.producer_kind == ProducerKind::Parser
                        && p.language == "typescript"
                        && p.repository == reference.repository
                        && p.generation == reference.generation
                })
                || !contains(full, &reference.source)
                || !valid_claim(field, &claims)
                || !valid_claim(target, &claims)
            {
                return None;
            }
            let ContainerRef::Entity(owner) = field.container? else {
                return None;
            };
            let owner = *entities.get(&owner)?;
            if !entity_current(owner, files, provenance)
                || !matches!(
                    owner.kind,
                    EntityKind::TypeAlias | EntityKind::Function | EntityKind::Struct
                )
                || !owner
                    .evidence
                    .source
                    .as_ref()
                    .is_some_and(|s| s.span().file() == full.span().file())
                || reference.enclosing.is_some_and(|id| {
                    entities.get(&id).is_none_or(|e| {
                        !entity_current(e, files, provenance)
                            || !e
                                .evidence
                                .source
                                .as_ref()
                                .is_some_and(|s| s.span().file() == full.span().file())
                    })
                })
            {
                return None;
            }
            Some(KeyProof {
                envelope,
                module,
                native_import,
                field,
                definition: definition.clone(),
                target,
                target_definition: target_definition.clone(),
                reference: reference.clone(),
                certificate,
            })
        })();
        index
            .keys
            .entry(span)
            .and_modify(|entry| *entry = None)
            .or_insert(proof);
    }
    Ok(())
}

fn current(source: &SourceRef, files: &BTreeMap<FileId, &FileRecord>) -> bool {
    files.get(&source.span().file()).is_some_and(|file| {
        file.language == "typescript"
            && source.repository() == file.repository
            && source.generation() == file.generation
            && source.content_hash() == file.content_hash
            && source.span().start_byte() < source.span().end_byte()
            && source.span().end_byte() <= file.byte_length
    })
}

fn entity_current(
    entity: &EntityRecord,
    files: &BTreeMap<FileId, &FileRecord>,
    provenance: &BTreeMap<FactId, &ProvenanceRecord>,
) -> bool {
    entity.language == "typescript"
        && entity.evidence.source.as_ref().is_some_and(|source| {
            current(source, files)
                && entity.repository == source.repository()
                && entity.generation == source.generation()
        })
        && provenance.get(&entity.provenance).is_some_and(|p| {
            p.producer_kind == ProducerKind::Parser
                && p.language == "typescript"
                && p.repository == entity.repository
                && p.generation == entity.generation
        })
}

fn own_definition(
    definition: &OccurrenceRecord,
    entity: &EntityRecord,
    files: &BTreeMap<FileId, &FileRecord>,
) -> bool {
    definition.repository == entity.repository
        && definition.generation == entity.generation
        && definition.file == definition.source.span().file()
        && current(&definition.source, files)
        && definition.provenance == entity.provenance
        && definition.evidence.source == entity.evidence.source
        && definition.enclosing
            == match entity.container {
                Some(ContainerRef::Entity(id)) => Some(id),
                _ => None,
            }
        && entity
            .evidence
            .source
            .as_ref()
            .is_some_and(|source| contains(source, &definition.source))
}

fn valid_claim(
    entity: &EntityRecord,
    claims: &BTreeMap<SymbolId, Option<&ExtensionEnvelope>>,
) -> bool {
    let Some(claim) = claims.get(&entity.id) else {
        return true;
    };
    let Some(envelope) = claim else { return false };
    rootlight_ir::decode_symbol_identity_claim_envelope(envelope).is_ok_and(|claim| {
        envelope.repository == entity.repository
            && envelope.generation == entity.generation
            && envelope.provenance == entity.provenance
            && envelope.evidence.source == entity.evidence.source
            && claim.symbol == entity.id
            && claim.repository == entity.repository
            && claim.kind == entity.kind
            && claim.language == entity.language
            && claim.container == entity.container
            && claim.declared_identity == entity.canonical_name
            && claim.derived_symbol() == entity.id
    })
}

fn contains(outer: &SourceRef, inner: &SourceRef) -> bool {
    outer.repository() == inner.repository()
        && outer.generation() == inner.generation()
        && outer.content_hash() == inner.content_hash()
        && outer.span().file() == inner.span().file()
        && outer.span().start_byte() <= inner.span().start_byte()
        && inner.span().end_byte() <= outer.span().end_byte()
}

pub(super) fn resolve(
    index: &TypeScriptIndex<'_>,
    occurrence: &OccurrenceRecord,
) -> ResolutionDecision {
    let confidence = rootlight_ir::Confidence::new(900).expect("source proof confidence is valid");
    let proof = index.key_proof(occurrence);
    ResolutionDecision {
        occurrence: occurrence.id,
        outcome: proof.map_or_else(
            || ResolutionOutcome::Unresolved {
                reason: UnresolvedReason::MissingDependency,
                confidence: rootlight_ir::Confidence::new(0).expect("zero confidence is valid"),
            },
            |proof| ResolutionOutcome::Resolved {
                symbol: proof.target.id,
                confidence,
            },
        ),
        explanation: ResolutionExplanation {
            rule: ResolutionRule::TypeScriptCompilerKey,
            provider_name: RESOLVER_PROVIDER_NAME,
            provider_version: RESOLVER_PROVIDER_VERSION,
            candidates: proof.map_or_else(Vec::new, |proof| {
                vec![CandidateExplanation {
                    symbol: proof.target.id,
                    score: confidence,
                    positive_signals: vec![ResolutionSignal::TypeScriptCompilerKey],
                    penalties: Vec::new(),
                }]
            }),
            rejected_candidates: Vec::new(),
            rejected_total: 0,
            completeness_assumptions: vec![
                CompletenessAssumption::ValidatedNormalizedDocument,
                CompletenessAssumption::SingleGeneration,
                CompletenessAssumption::HostSelectedCompilerPrograms,
                CompletenessAssumption::NoRepositoryExecution,
            ],
        },
    }
}
