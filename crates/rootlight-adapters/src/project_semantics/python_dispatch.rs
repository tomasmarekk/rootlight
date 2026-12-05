use super::{
    AdapterError, BTreeMap, BTreeSet, EntityKind, OccurrenceDraft, ProjectDefinitionIndex,
    ProjectFactsBuilder, ProjectImportTargetIndex, ResolutionCandidates, ResolutionKind,
    SourceSpan, SymbolId, is_identifier, python_import_anchor, source_text,
};

const MAX_ANNOTATION_BYTES: usize = 512;
const MAX_ANNOTATION_ALTERNATIVES: usize = 8;

impl ProjectFactsBuilder<'_, '_, '_> {
    pub(super) fn python_annotated_dispatch(
        &self,
        call: &OccurrenceDraft,
        formal_reads: &BTreeMap<SourceSpan, SymbolId>,
        formal_writes: &BTreeSet<SymbolId>,
        definitions: &ProjectDefinitionIndex,
        import_targets: &ProjectImportTargetIndex,
    ) -> Result<Option<ResolutionCandidates>, AdapterError> {
        let Some((receiver, owner)) = call.qualifier.as_deref().zip(call.enclosing_declaration)
        else {
            return Ok(None);
        };
        let Some(formal) = self
            .python_formal_targets
            .get(&(call.file, owner))
            .and_then(|formals| formals.get(receiver))
            .and_then(Option::as_ref)
        else {
            return Ok(None);
        };
        let source = self.input_for_file(call.file)?.source().bytes();
        let start = call.source.span().start_byte();
        let Some(receiver_end) = u64::try_from(receiver.len())
            .ok()
            .and_then(|length| start.checked_add(length))
        else {
            return Ok(None);
        };
        let Ok(receiver_span) = SourceSpan::new(call.file, start, receiver_end) else {
            return Ok(None);
        };
        if formal_reads
            .get(&receiver_span)
            .is_none_or(|symbol| formal_writes.contains(symbol))
            || source_text(source, receiver_span) != Some(receiver)
        {
            return Ok(None);
        }

        let Some(annotation) = written_union(source, formal.source.span(), receiver) else {
            return Ok(None);
        };
        self.budget
            .expand(annotation.len(), self.request.limits(), self.cancellation)?;
        let Some(methods) = definitions.get(&call.name) else {
            return Ok(None);
        };
        let mut candidates = BTreeSet::new();
        for (span, name) in annotation {
            let marker = self
                .python_union_imports
                .get(&(span.file(), span.end_byte()))
                .copied()
                .flatten();
            let Some(binding) =
                python_import_anchor(span, marker, &|span| source_text(source, span))
            else {
                return Ok(None);
            };
            let Some(class) = self.python_named_import_target(
                binding,
                name,
                definitions,
                import_targets,
                |kind| kind == EntityKind::Class,
            )?
            else {
                return Ok(None);
            };
            self.budget
                .expand(methods.len(), self.request.limits(), self.cancellation)?;
            let mut owned = methods
                .iter()
                .filter(|method| self.python_method_owners.get(&method.symbol) == Some(&class));
            let Some(method) = owned.next().filter(|_| owned.next().is_none()) else {
                return Ok(None);
            };
            candidates.insert(method.symbol);
        }
        // A written type bounds these hints, but Python does not enforce it at runtime.
        Ok(Some(ResolutionCandidates {
            symbols: candidates.into_iter().collect(),
            kind: ResolutionKind::DynamicDispatch,
        }))
    }
}

fn written_union<'source>(
    source: &'source [u8],
    formal: SourceSpan,
    receiver: &str,
) -> Option<Vec<(SourceSpan, &'source str)>> {
    let start = usize::try_from(formal.start_byte()).ok()?;
    let end = usize::try_from(formal.end_byte()).ok()?;
    if end.checked_sub(start)? > MAX_ANNOTATION_BYTES {
        return None;
    }
    let text = source_text(source, formal)?;
    let tail = text.strip_prefix(receiver)?;
    let annotation = tail.trim_ascii_start().strip_prefix(':')?;
    let mut offset = start.checked_add(text.len().checked_sub(annotation.len())?)?;
    let mut names = Vec::new();
    for arm in annotation.split('|') {
        let name = arm.trim_ascii();
        if names.len() == MAX_ANNOTATION_ALTERNATIVES || !is_identifier(name) {
            return None;
        }
        let low = offset.checked_add(arm.len().checked_sub(arm.trim_ascii_start().len())?)?;
        let high = low.checked_add(name.len())?;
        names.push((
            SourceSpan::new(
                formal.file(),
                u64::try_from(low).ok()?,
                u64::try_from(high).ok()?,
            )
            .ok()?,
            name,
        ));
        offset = offset.checked_add(arm.len())?.checked_add(1)?;
    }
    (names.len() >= 2).then_some(names)
}
