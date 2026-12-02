//! Finds dispatch candidates carried from an authored factory argument to a lexical binding.

use super::*;

const RULE: &str = "typescript.written-captured-callback/1";

impl<'a> Frame<'a> {
    pub(super) fn lexical_read(
        &self,
        span: SourceSpan,
    ) -> Option<(&'a OccurrenceRecord, &'a EntityRecord)> {
        let read = self.site(span, OccurrenceRole::Read)?;
        let entity = self.resolved(read, RelationPredicate::Reads)?;
        let reference = self.site(span, OccurrenceRole::Reference)?;
        let source = self.physical(span)?;
        (read.source == source
            && reference.source == source
            && self.resolved(reference, RelationPredicate::RefersTo)?.id == entity.id)
            .then_some((read, entity))
    }

    pub(super) fn reads_parameter(
        &self,
        span: SourceSpan,
        declaration: SourceSpan,
    ) -> Option<&'a OccurrenceRecord> {
        let (read, entity) = self.lexical_read(span)?;
        (entity.kind == EntityKind::Parameter
            && entity.evidence.source.as_ref() == self.physical(declaration).as_ref())
        .then_some(read)
    }
}

impl Resolver<'_, '_> {
    pub(super) fn captured_callback(
        &mut self,
        call: &OccurrenceRecord,
    ) -> Result<Option<Binding>, FirstSliceError> {
        let span = call.source.span();
        if self
            .frame
            .text(span)
            .is_none_or(|text| !text.ends_with('!'))
            || self.frame.physical(span).as_ref() != Some(&call.source)
        {
            return Ok(None);
        }
        let file = call.file;
        self.syntax(file)?;
        let Some((syntax, module)) = self
            .syntax
            .get(&file)
            .and_then(Option::as_ref)
            .zip(self.frame.modules.get(&file))
        else {
            return Ok(None);
        };
        let Some((read, variable)) = syntax
            .asserted_call_binding(span)
            .and_then(|name| self.frame.lexical_read(name))
            .filter(|(_, variable)| variable.kind == EntityKind::Variable)
        else {
            return Ok(None);
        };
        let Some(declaration) = variable.evidence.source.as_ref().filter(|source| {
            source.span().file() == file
                && self.frame.physical(source.span()).as_ref() == Some(source)
        }) else {
            return Ok(None);
        };
        let bytes = module.snapshot.content();
        let adapter_error =
            |_| current_cancellation(self.cancellation).unwrap_or(FirstSliceError::Adapter);
        let Some(write_span) = syntax
            .captured_callback_write(declaration.span(), bytes, &mut self.work, self.cancellation)
            .map_err(adapter_error)?
        else {
            return Ok(None);
        };
        let Some(write) = self
            .frame
            .site(write_span, OccurrenceRole::Write)
            .filter(|site| {
                self.frame.physical(write_span).as_ref() == Some(&site.source)
                    && self
                        .frame
                        .resolved(site, RelationPredicate::Writes)
                        .is_some_and(|entity| entity.id == variable.id)
            })
        else {
            return Ok(None);
        };
        let Some(capture) = syntax
            .captured_callback_assignment(write_span, bytes, &mut self.work, self.cancellation)
            .map_err(adapter_error)?
        else {
            return Ok(None);
        };
        let Some(parameter) = self.frame.reads_parameter(capture.value, capture.parameter) else {
            return Ok(None);
        };
        if !syntax
            .unchanged_parameter(capture.parameter, bytes, &mut self.work, self.cancellation)
            .map_err(adapter_error)?
        {
            return Ok(None);
        }
        let Some(factory) = self.factory_invocation(capture.factory_callee)? else {
            return Ok(None);
        };
        let factory_file = factory.source.span().file();
        self.syntax(factory_file)?;
        let Some((syntax, module)) = self
            .syntax
            .get(&factory_file)
            .and_then(Option::as_ref)
            .zip(self.frame.modules.get(&factory_file))
        else {
            return Ok(None);
        };
        let Some(supply) = syntax
            .supplied_callback_value(
                factory.source.span(),
                (capture.callback_index, capture.parameter_index),
                module.snapshot.content(),
                &mut self.work,
                self.cancellation,
            )
            .map_err(adapter_error)?
        else {
            return Ok(None);
        };
        let Some(factory_parameter) = self
            .frame
            .reads_parameter(supply.parameter_use, supply.parameter)
        else {
            return Ok(None);
        };
        let Some(body) = self.frame.physical(supply.callable) else {
            return Ok(None);
        };
        let Some(target) = self
            .frame
            .written_callables
            .get(&supply.callable)
            .copied()
            .flatten()
            .filter(|entity| entity.evidence.source.as_ref() == Some(&body))
        else {
            return Ok(None);
        };
        let mut binding = Binding::new(variable, declaration.clone());
        binding.callable = Callable::RuntimeCandidate(target.id, RULE);
        binding.sources.extend(factory.binding.sources);
        binding.parents.extend(factory.binding.parents);
        binding.sources.extend([factory.source, body]);
        for source in [
            capture.assignment,
            capture.parameter,
            capture.callback,
            capture.factory_call,
            supply.invocation,
            supply.parameter,
        ] {
            let Some(source) = self.frame.physical(source) else {
                return Ok(None);
            };
            binding.sources.insert(source);
        }
        for site in [read, write, parameter, factory_parameter] {
            binding.observe(site);
        }
        Ok(Some(binding))
    }
}
