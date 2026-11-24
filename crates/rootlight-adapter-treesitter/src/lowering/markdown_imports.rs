//! Materializes source-owned Markdown JavaScript import receiver bindings.
//! The isolated guest parser proves lexical visibility. Lowering joins that
//! proof to a current physical Module and the preserved native Import Definition.

use std::collections::HashMap;

use rootlight_adapter_sdk::{AdapterError, SinkError, SyntaxFact, SyntaxFactKind};
use rootlight_cancel::Cancellation;
use rootlight_ids::{ContentHash, SymbolId, content_hash};
use rootlight_ir::{
    ContainerRef, EntityKind, EntityRecord, OccurrenceRecord, SourceRef, SourceSpan,
};

use super::MaterializedEntity;

const RECEIVER: &str = "javascript.markdown_import_receiver.reference";

pub(super) fn reference(fact: &SyntaxFact) -> bool {
    fact.kind() == SyntaxFactKind::Occurrence && fact.syntax_kind().as_str() == RECEIVER
}

#[derive(Default)]
pub(super) struct Targets<'a> {
    imports: HashMap<(SymbolId, ContentHash), Option<&'a EntityRecord>>,
}

impl<'a> Targets<'a> {
    pub(super) fn new(
        facts: &HashMap<u64, &SyntaxFact>,
        materialized: &'a HashMap<u64, MaterializedEntity>,
        physical: impl Fn(SourceSpan) -> Result<SourceSpan, AdapterError>,
        cancellation: &Cancellation,
    ) -> Result<Self, AdapterError> {
        let mut targets = Self::default();
        if !facts.values().any(|fact| reference(fact)) {
            return Ok(targets);
        }
        for entity in materialized.values() {
            cancellation.check()?;
            let import = &entity.record;
            if import.kind != EntityKind::Import || import.language != "javascript" {
                continue;
            }
            let (Some(ContainerRef::Entity(module)), Some(declaration), Some(definition)) = (
                import.container,
                import.evidence.source.as_ref(),
                entity
                    .definition_local_id
                    .and_then(|local| facts.get(&local)),
            ) else {
                continue;
            };
            if definition.kind() != SyntaxFactKind::Occurrence
                || definition.syntax_kind().as_str() != "javascript.identifier.definition"
                || physical(definition.span())? != declaration.span()
            {
                continue;
            }
            targets
                .imports
                .try_reserve(1)
                .map_err(|_| SinkError::AllocationFailed)?;
            targets
                .imports
                .entry((module, content_hash(import.canonical_name.as_bytes())))
                .and_modify(|prior| *prior = None)
                .or_insert(Some(import));
        }
        Ok(targets)
    }

    pub(super) fn resolve(
        &self,
        occurrence: &OccurrenceRecord,
        enclosing: Option<&MaterializedEntity>,
    ) -> Option<SymbolId> {
        let module = &enclosing?.record;
        if module.kind != EntityKind::Module
            || module.language != "javascript"
            || module.provenance != occurrence.provenance
        {
            return None;
        }
        let body = module.evidence.source.as_ref()?;
        let import = self
            .imports
            .get(&(module.id, occurrence.syntactic_text_hash))?
            .as_ref()?;
        let declaration = import.evidence.source.as_ref()?;
        (import.provenance == occurrence.provenance
            && contains(body, &occurrence.source)
            && contains(body, declaration))
        .then_some(import.id)
    }
}

fn contains(body: &SourceRef, site: &SourceRef) -> bool {
    body.repository() == site.repository()
        && body.generation() == site.generation()
        && body.content_hash() == site.content_hash()
        && body.span().file() == site.span().file()
        && body.span().start_byte() <= site.span().start_byte()
        && site.span().start_byte() < site.span().end_byte()
        && site.span().end_byte() <= body.span().end_byte()
}
