//! Resolves a written callable element carried through a returned object's accessor.

use super::*;
use rootlight_adapter_treesitter::TypeScriptForwardedArgument;

const RULE: &str = "typescript.written-indexed-accessor/1";
const MAX_FACTORY_STEPS: usize = 6;

impl Resolver<'_, '_> {
    pub(super) fn indexed_accessor(
        &mut self,
        call: &OccurrenceRecord,
    ) -> Result<Option<Binding>, FirstSliceError> {
        let span = call.source.span();
        if self
            .frame
            .text(span)
            .is_none_or(|text| !text.ends_with(']') || !text.contains('.'))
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
        let Some(projection) = syntax.indexed_property_call(span, module.snapshot.content()) else {
            return Ok(None);
        };
        let Some((receiver, wrapper)) = self.frame.lexical_read(projection.receiver) else {
            return Ok(None);
        };
        let Some((property, declaration)) = self
            .frame
            .text(projection.property)
            .zip(wrapper.evidence.source.as_ref())
            .filter(|(_, source)| source.span().file() == file)
        else {
            return Ok(None);
        };
        let Some(initializer) = syntax.array_factory_initializer(declaration.span()) else {
            return Ok(None);
        };
        let Some((array_use, array)) = self.frame.lexical_read(initializer.value) else {
            return Ok(None);
        };
        let Some(array_source) = array
            .evidence
            .source
            .as_ref()
            .filter(|source| source.span().file() == file)
        else {
            return Ok(None);
        };
        let Some(element) = syntax
            .const_array_callable(
                array_source.span(),
                projection.index,
                &mut self.work,
                self.cancellation,
            )
            .map_err(|_| {
                current_cancellation(self.cancellation).unwrap_or(FirstSliceError::Adapter)
            })?
        else {
            return Ok(None);
        };
        let Some(body) = self.frame.physical(element) else {
            return Ok(None);
        };
        let Some(target) = self
            .frame
            .written_callables
            .get(&element)
            .copied()
            .flatten()
            .filter(|entity| entity.evidence.source.as_ref() == Some(&body))
        else {
            return Ok(None);
        };
        let mut binding = Binding::new(wrapper, declaration.clone());
        binding.callable = Callable::RuntimeCandidate(target.id, RULE);
        binding.sources.extend([body, array_source.clone()]);
        binding
            .sources
            .extend(self.frame.physical(projection.property));
        binding.observe(receiver);
        binding.observe(array_use);
        if !self.trace_accessor(initializer, property.as_bytes(), &mut binding)? {
            return Ok(None);
        }
        Ok(Some(binding))
    }

    fn trace_accessor(
        &mut self,
        mut argument: TypeScriptForwardedArgument,
        property: &[u8],
        binding: &mut Binding,
    ) -> Result<bool, FirstSliceError> {
        let mut visited = BTreeSet::new();
        for _ in 0..MAX_FACTORY_STEPS {
            check_cancellation(self.cancellation)?;
            if !visited.insert(argument.callee) {
                return Ok(false);
            }
            let Some(factory) = self.factory_invocation(argument.callee)? else {
                return Ok(false);
            };
            let at = factory.source.span();
            let file = at.file();
            self.syntax(file)?;
            let Some((syntax, module)) = self
                .syntax
                .get(&file)
                .and_then(Option::as_ref)
                .zip(self.frame.modules.get(&file))
            else {
                return Ok(false);
            };
            let Some(parameter) = syntax.positional_parameter(at, argument.position) else {
                return Ok(false);
            };
            let bytes = module.snapshot.content();
            let adapter_error =
                |_| current_cancellation(self.cancellation).unwrap_or(FirstSliceError::Adapter);
            if !syntax
                .unchanged_parameter(parameter, bytes, &mut self.work, self.cancellation)
                .map_err(adapter_error)?
            {
                return Ok(false);
            }
            binding.sources.extend(factory.binding.sources);
            binding.parents.extend(factory.binding.parents);
            binding.sources.insert(factory.source);
            binding.sources.extend(self.frame.physical(argument.call));
            binding.sources.extend(self.frame.physical(parameter));
            if let Some(registration) = syntax
                .returned_property_registration(
                    at,
                    parameter,
                    property,
                    bytes,
                    &mut self.work,
                    self.cancellation,
                )
                .map_err(adapter_error)?
            {
                let Some(read) = self
                    .frame
                    .reads_parameter(registration.argument.value, parameter)
                else {
                    return Ok(false);
                };
                let Some((receiver_read, receiver)) =
                    self.frame.lexical_read(registration.receiver)
                else {
                    return Ok(false);
                };
                let Some((returned_read, returned)) =
                    self.frame.lexical_read(registration.returned)
                else {
                    return Ok(false);
                };
                if receiver.id != returned.id
                    || receiver.evidence.source.as_ref()
                        != self.frame.physical(registration.object).as_ref()
                {
                    return Ok(false);
                }
                for site in [read, receiver_read, returned_read] {
                    binding.observe(site);
                }
                for source in [registration.object, registration.key] {
                    binding.sources.extend(self.frame.physical(source));
                }
                return self.trace_getter(registration.argument, binding);
            }
            let Some(forwarded) = syntax
                .forwards_array_parameter(at, parameter, bytes, &mut self.work, self.cancellation)
                .map_err(adapter_error)?
            else {
                return Ok(false);
            };
            let Some(read) = self.frame.reads_parameter(forwarded.value, parameter) else {
                return Ok(false);
            };
            binding.observe(read);
            argument = forwarded;
        }
        Ok(false)
    }

    fn trace_getter(
        &mut self,
        argument: TypeScriptForwardedArgument,
        binding: &mut Binding,
    ) -> Result<bool, FirstSliceError> {
        let Some(factory) = self.factory_invocation(argument.callee)? else {
            return Ok(false);
        };
        let at = factory.source.span();
        let file = at.file();
        self.syntax(file)?;
        let Some((syntax, module)) = self
            .syntax
            .get(&file)
            .and_then(Option::as_ref)
            .zip(self.frame.modules.get(&file))
        else {
            return Ok(false);
        };
        let Some(parameter) = syntax.positional_parameter(at, argument.position) else {
            return Ok(false);
        };
        let Some(descriptor) = syntax
            .accessor_parameter(
                at,
                parameter,
                module.snapshot.content(),
                &mut self.work,
                self.cancellation,
            )
            .map_err(|_| {
                current_cancellation(self.cancellation).unwrap_or(FirstSliceError::Adapter)
            })?
        else {
            return Ok(false);
        };
        // A written local Object binding can replace the standard property installer.
        let standard_receiver = [OccurrenceRole::Reference, OccurrenceRole::Read]
            .into_iter()
            .all(|role| {
                self.frame
                    .site(descriptor.builtin, role)
                    .is_some_and(|site| {
                        matches!(site.target, OccurrenceTarget::Unresolved { .. })
                            && self.frame.edges.get(&site.id).is_none_or(Vec::is_empty)
                    })
            });
        if !standard_receiver {
            return Ok(false);
        }
        let Some(value) = self.frame.reads_parameter(descriptor.value, parameter) else {
            return Ok(false);
        };
        let Some(receiver) = syntax
            .positional_parameter(at, 0)
            .and_then(|param| self.frame.reads_parameter(descriptor.receiver, param))
        else {
            return Ok(false);
        };
        let Some(key) = syntax
            .positional_parameter(at, 1)
            .and_then(|param| self.frame.reads_parameter(descriptor.key, param))
        else {
            return Ok(false);
        };
        binding.sources.extend(factory.binding.sources);
        binding.parents.extend(factory.binding.parents);
        binding.sources.insert(factory.source);
        for span in [
            argument.call,
            parameter,
            descriptor.registration,
            descriptor.getter,
        ] {
            binding.sources.extend(self.frame.physical(span));
        }
        for site in [value, receiver, key] {
            binding.observe(site);
        }
        Ok(true)
    }
}
