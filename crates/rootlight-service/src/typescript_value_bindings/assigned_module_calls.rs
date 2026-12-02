//! Retains dispatch supported by a module let binding and its sole written assignment.

use super::*;

#[derive(Clone)]
pub(super) struct WrittenAssignment<'a> {
    write: &'a OccurrenceRecord,
    body: SourceRef,
    target: SymbolId,
    initial: Option<Binding>,
}

impl<'a> Resolver<'a, '_> {
    pub(super) fn bind_written_assignment(
        &mut self,
        declaration: SourceSpan,
        binding: &mut Binding,
    ) -> Result<(), FirstSliceError> {
        if !matches!(binding.callable, Callable::Unknown) {
            return Ok(());
        }
        let symbol = binding.symbol;
        if !self.assigned_callables.contains_key(&symbol) {
            let assignment = self.module_assignment(declaration, symbol)?;
            self.assigned_callables.insert(symbol, assignment);
        }
        let Some(assignment) = self
            .assigned_callables
            .get(&symbol)
            .and_then(Option::as_ref)
        else {
            return Ok(());
        };
        binding.observe(assignment.write);
        binding.sources.insert(assignment.body.clone());
        binding.parents.insert(FactRef::Entity(assignment.target));
        if let Some(initial) = &assignment.initial {
            binding.sources.extend(initial.sources.iter().cloned());
            binding.parents.extend(initial.parents.iter().copied());
            binding.callable =
                Callable::Uncertain("typescript.module-callable-assignment-unavailable/1");
        } else {
            // A successful call can only invoke the one assigned value.
            binding.callable = Callable::Runtime(assignment.target);
        }
        Ok(())
    }

    fn module_assignment(
        &mut self,
        declaration: SourceSpan,
        symbol: SymbolId,
    ) -> Result<Option<WrittenAssignment<'a>>, FirstSliceError> {
        let file = declaration.file();
        self.syntax(file)?;
        let Some((syntax, module)) = self
            .syntax
            .get(&file)
            .and_then(Option::as_ref)
            .zip(self.frame.modules.get(&file))
        else {
            return Ok(None);
        };
        let Some(assignment) = syntax
            .assigned_lexical_callable(
                declaration,
                module.snapshot.content(),
                &mut self.work,
                self.cancellation,
            )
            .map_err(|_| {
                current_cancellation(self.cancellation).unwrap_or(FirstSliceError::Adapter)
            })?
        else {
            return Ok(None);
        };
        let Some(write) = self
            .frame
            .site(assignment.write, OccurrenceRole::Write)
            .filter(|site| {
                self.frame.physical(assignment.write).as_ref() == Some(&site.source)
                    && self
                        .frame
                        .resolved(site, RelationPredicate::Writes)
                        .is_some_and(|entity| entity.id == symbol)
            })
        else {
            return Ok(None);
        };
        let Some(body) = self.frame.physical(assignment.body) else {
            return Ok(None);
        };
        let Some(target) = self
            .frame
            .written_callables
            .get(&assignment.body)
            .copied()
            .flatten()
            .filter(|entity| entity.evidence.source.as_ref() == Some(&body))
        else {
            return Ok(None);
        };
        let initial = if let Some(initial) = assignment.initializer {
            let Some(bound) = self.module_initial_callable(initial)? else {
                return Ok(None);
            };
            Some(bound)
        } else {
            None
        };
        Ok(Some(WrittenAssignment {
            write,
            body,
            target: target.id,
            initial,
        }))
    }

    fn module_initial_callable(
        &mut self,
        source: SourceSpan,
    ) -> Result<Option<Binding>, FirstSliceError> {
        let Some(read) = self
            .frame
            .site(source, OccurrenceRole::Read)
            .filter(|read| self.frame.physical(source).as_ref() == Some(&read.source))
        else {
            return Ok(None);
        };
        let Some(local) = self.frame.resolved(read, RelationPredicate::Reads) else {
            return Ok(None);
        };
        let mut binding = match local.kind {
            EntityKind::Function => {
                let Some(origin) = local.evidence.source.clone() else {
                    return Ok(None);
                };
                Binding::new(local, origin)
            }
            EntityKind::Import => {
                let Some(TypeScriptValueImport::Named { name, statement }) =
                    self.import_binding(local)?
                else {
                    return Ok(None);
                };
                let Some(mut binding) = self.named_function_import(name) else {
                    return Ok(None);
                };
                binding.sources.extend(self.frame.physical(statement));
                binding
            }
            _ => return Ok(None),
        };
        let Some(origin) = self.frame.entities[&binding.symbol]
            .evidence
            .source
            .as_ref()
            .filter(|source| self.frame.physical(source.span()).as_ref() == Some(source))
        else {
            return Ok(None);
        };
        let origin_span = origin.span();
        let file = origin_span.file();
        self.syntax(file)?;
        let Some((syntax, module)) = self
            .syntax
            .get(&file)
            .and_then(Option::as_ref)
            .zip(self.frame.modules.get(&file))
        else {
            return Ok(None);
        };
        let observed_read = (source.file() == file).then_some(source);
        if syntax.function_body(origin_span) != Some(true)
            || !syntax
                .immutable_module_factory(
                    origin_span,
                    observed_read,
                    module.snapshot.content(),
                    &mut self.work,
                    self.cancellation,
                )
                .map_err(|_| {
                    current_cancellation(self.cancellation).unwrap_or(FirstSliceError::Adapter)
                })?
        {
            return Ok(None);
        }
        binding.observe(read);
        Ok(Some(binding))
    }
}
