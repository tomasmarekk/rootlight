//! Resolves exact callables returned by immutable module functions.

use super::*;

#[derive(Clone)]
struct FactoryCall {
    source: SourceRef,
    binding: Binding,
}

#[derive(Clone)]
struct Member<'a> {
    callable: &'a EntityRecord,
    sources: [SourceRef; 2],
    definition: Option<SourceRef>,
}

#[derive(Clone)]
struct WrittenCallable<'a> {
    entity: &'a EntityRecord,
    body: SourceRef,
    definition: Option<SourceRef>,
}

#[derive(Clone)]
enum ReturnedCallable<'a> {
    Direct(WrittenCallable<'a>),
    Boolean {
        argument: usize,
        selector: [SourceRef; 2],
        alternatives: [WrittenCallable<'a>; 2],
    },
}

#[derive(Default)]
pub(super) struct ReturnedObjects<'a> {
    calls: BTreeMap<SourceSpan, Option<FactoryCall>>,
    values: BTreeMap<SourceSpan, Option<ReturnedCallable<'a>>>,
    immutable: BTreeMap<SourceSpan, bool>,
    members: BTreeMap<(SourceSpan, &'a str), Option<Member<'a>>>,
}

impl<'a> Resolver<'a, '_> {
    pub(super) fn bind_call_owner(
        &mut self,
        site: &OccurrenceRecord,
        binding: &mut Binding,
    ) -> Result<(), FirstSliceError> {
        if !matches!(binding.callable, Callable::Runtime(target) if target != binding.symbol) {
            return Ok(());
        }
        let Some(owner) = site
            .enclosing
            .and_then(|id| self.frame.entities.get(&id).copied())
            .filter(|entity| {
                matches!(
                    entity.kind,
                    EntityKind::Function
                        | EntityKind::Method
                        | EntityKind::Constructor
                        | EntityKind::Closure
                )
            })
        else {
            return Ok(());
        };
        let Some(source) = owner.evidence.source.as_ref().filter(|source| {
            source.span().file() == site.file
                && self.frame.physical(source.span()).as_ref() == Some(source)
        }) else {
            return Ok(());
        };
        let file = site.file;
        self.syntax(file)?;
        if let Some(syntax) = self.syntax.get(&file).and_then(Option::as_ref)
            && syntax
                .invocation_owner(site.source.span(), &mut self.work, self.cancellation)
                .map_err(|_| {
                    current_cancellation(self.cancellation).unwrap_or(FirstSliceError::Adapter)
                })?
                == Some(source.span())
        {
            binding.call_owner = Some((owner.id, source.clone()));
        }
        Ok(())
    }

    pub(super) fn bind_returned_callable(
        &mut self,
        callee: SourceSpan,
        binding: &mut Binding,
    ) -> Result<bool, FirstSliceError> {
        let Some(factory) = self.factory_invocation(callee)? else {
            return Ok(false);
        };
        let span = factory.source.span();
        if !self.returned_objects.values.contains_key(&span) {
            let value = self.read_returned_callable(span)?;
            self.returned_objects.values.insert(span, value);
        }
        let Some(value) = self.returned_objects.values.get(&span).cloned().flatten() else {
            return Ok(false);
        };
        let chosen = match value {
            ReturnedCallable::Direct(value) => value,
            ReturnedCallable::Boolean {
                argument,
                selector,
                alternatives,
            } => {
                let file = callee.file();
                self.syntax(file)?;
                let Some(syntax) = self.syntax.get(&file).and_then(Option::as_ref) else {
                    return Ok(false);
                };
                let selected = syntax
                    .boolean_factory_argument(callee, argument, &mut self.work, self.cancellation)
                    .map_err(|_| {
                        current_cancellation(self.cancellation).unwrap_or(FirstSliceError::Adapter)
                    })?;
                let Some((selected, site)) = selected else {
                    binding.callable = Callable::UncertainFactory;
                    binding.sources.extend(selector);
                    for value in alternatives {
                        binding.sources.insert(value.body);
                        binding.parents.insert(FactRef::Entity(value.entity.id));
                    }
                    binding.use_factory_invocation(factory);
                    return Ok(true);
                };
                let Some(site) = self.frame.physical(site) else {
                    return Ok(false);
                };
                binding.sources.extend(selector);
                binding.sources.insert(site);
                let [no, yes] = alternatives;
                if selected { yes } else { no }
            }
        };
        binding.callable = Callable::Runtime(chosen.entity.id);
        binding.sources.insert(chosen.body);
        binding.sources.extend(chosen.definition);
        binding.parents.insert(FactRef::Entity(chosen.entity.id));
        binding.use_factory_invocation(factory);
        Ok(true)
    }

    pub(super) fn bind_returned_object_callable(
        &mut self,
        declaration: SourceSpan,
        binding: &mut Binding,
    ) -> Result<(), FirstSliceError> {
        let file = declaration.file();
        self.syntax(file)?;
        let Some((selector, property, callee)) = (|| {
            let syntax = self.syntax.get(&file)?.as_ref()?;
            let (selector, callee) = syntax.destructured_factory(declaration)?;
            let bytes = self.frame.modules.get(&file)?.snapshot.content();
            let property = syntax.destructured_selector(selector, bytes)?;
            Some((self.frame.physical(selector)?, property, callee))
        })() else {
            return Ok(());
        };
        let Some(factory) = self.factory_invocation(callee)? else {
            return Ok(());
        };
        let key = (factory.source.span(), property);
        if !self.returned_objects.members.contains_key(&key) {
            let member = self.object_factory_member(key.0, key.1)?;
            self.returned_objects.members.insert(key, member);
        }
        let Some(member) = self
            .returned_objects
            .members
            .get(&key)
            .and_then(Option::as_ref)
        else {
            return Ok(());
        };
        binding.callable = Callable::Runtime(member.callable.id);
        binding.sources.insert(selector);
        binding.sources.extend(member.sources.iter().cloned());
        binding.sources.extend(member.definition.iter().cloned());
        binding.parents.insert(FactRef::Entity(member.callable.id));
        binding.use_factory_invocation(factory);
        Ok(())
    }

    fn factory_invocation(
        &mut self,
        callee: SourceSpan,
    ) -> Result<Option<FactoryCall>, FirstSliceError> {
        if let Some(result) = self.returned_objects.calls.get(&callee) {
            return Ok(result.clone());
        }
        let result = self.read_factory_invocation(callee)?;
        self.returned_objects.calls.insert(callee, result.clone());
        Ok(result)
    }

    fn read_factory_invocation(
        &mut self,
        callee: SourceSpan,
    ) -> Result<Option<FactoryCall>, FirstSliceError> {
        let Some(site) = self.frame.site(callee, OccurrenceRole::CallSite) else {
            return Ok(None);
        };
        let direct = matches!(
            site.syntax_kind.as_str(),
            "typescript.direct_module_call.call" | "typescript.direct_module_call_site.call"
        );
        if !(direct || site.syntax_kind == "typescript.call.call")
            || self.frame.physical(callee).as_ref() != Some(&site.source)
        {
            return Ok(None);
        }
        let read = self
            .frame
            .site(callee, OccurrenceRole::Read)
            .filter(|read| read.source == site.source);
        let local = read
            .and_then(|read| self.frame.resolved(read, RelationPredicate::Reads))
            .or_else(|| {
                self.frame
                    .resolved(site, RelationPredicate::Calls)
                    .filter(|target| {
                        direct
                            && target.kind == EntityKind::Function
                            && target
                                .evidence
                                .source
                                .as_ref()
                                .is_some_and(|source| source.span().file() == callee.file())
                    })
            });
        let Some(local) = local else {
            return Ok(None);
        };
        let mut binding = match local.kind {
            EntityKind::Function => {
                let Some(source) = &local.evidence.source else {
                    return Ok(None);
                };
                if !self
                    .frame
                    .resolved(site, RelationPredicate::Calls)
                    .is_some_and(|entity| entity.id == local.id)
                {
                    return Ok(None);
                }
                Binding::new(local, source.clone())
            }
            EntityKind::Import => {
                let Some(TypeScriptValueImport::Named { name, statement }) =
                    self.import_binding(local)?
                else {
                    return Ok(None);
                };
                let Some(mut binding) = self.named_factory_import(name) else {
                    return Ok(None);
                };
                match site.target {
                    OccurrenceTarget::Resolved { symbol } if symbol == binding.symbol => {}
                    OccurrenceTarget::Unresolved { .. }
                        if self.frame.edges.get(&site.id).is_none_or(Vec::is_empty) => {}
                    _ => return Ok(None),
                }
                binding.sources.extend(self.frame.physical(statement));
                binding
            }
            _ => return Ok(None),
        };
        let Some(source) = self
            .frame
            .entities
            .get(&binding.symbol)
            .filter(|entity| entity.kind == EntityKind::Function)
            .and_then(|entity| entity.evidence.source.clone())
            .filter(|source| self.frame.physical(source.span()).as_ref() == Some(source))
        else {
            return Ok(None);
        };
        if !matches!(binding.callable, Callable::Runtime(target) if target == binding.symbol) {
            return Ok(None);
        }
        // The pending import pass can replace the call occurrence. Its source is
        // still exact, but derived facts must keep only parents that survive.
        binding.sources.insert(site.source.clone());
        if let Some(read) = read {
            binding.observe(read);
        }
        Ok(Some(FactoryCall { source, binding }))
    }

    fn named_factory_import(&self, name: SourceSpan) -> Option<Binding> {
        let reference = self.frame.site(name, OccurrenceRole::Reference)?;
        let import = self.frame.site(name, OccurrenceRole::ImportUse)?;
        if reference.syntax_kind != "typescript.import_name.reference"
            || import.syntax_kind != reference.syntax_kind
            || self.frame.physical(name).as_ref() != Some(&reference.source)
            || reference.source != import.source
        {
            return None;
        }
        let target = self
            .frame
            .resolved(reference, RelationPredicate::RefersTo)?;
        if target.kind != EntityKind::Function
            || self.frame.resolved(import, RelationPredicate::RefersTo)?.id != target.id
        {
            return None;
        }
        let mut binding = Binding::new(target, target.evidence.source.clone()?);
        binding.observe(reference);
        binding.observe(import);
        Some(binding)
    }

    fn immutable_factory(&mut self, factory: SourceSpan) -> Result<bool, FirstSliceError> {
        if let Some(result) = self.returned_objects.immutable.get(&factory) {
            return Ok(*result);
        }
        let file = factory.file();
        self.syntax(file)?;
        let immutable = match (
            self.syntax.get(&file).and_then(Option::as_ref),
            self.frame.modules.get(&file),
        ) {
            (Some(syntax), Some(module)) => syntax
                .immutable_module_factory(
                    factory,
                    module.snapshot.content(),
                    &mut self.work,
                    self.cancellation,
                )
                .map_err(|_| {
                    current_cancellation(self.cancellation).unwrap_or(FirstSliceError::Adapter)
                })?,
            _ => false,
        };
        self.returned_objects.immutable.insert(factory, immutable);
        Ok(immutable)
    }

    fn read_returned_callable(
        &mut self,
        factory: SourceSpan,
    ) -> Result<Option<ReturnedCallable<'a>>, FirstSliceError> {
        if !self.immutable_factory(factory)? {
            return Ok(None);
        }
        let file = factory.file();
        let Some((syntax, module)) = self
            .syntax
            .get(&file)
            .and_then(Option::as_ref)
            .zip(self.frame.modules.get(&file))
        else {
            return Ok(None);
        };
        let bytes = module.snapshot.content();
        let failure =
            |_| current_cancellation(self.cancellation).unwrap_or(FirstSliceError::Adapter);
        if let Some((body, definition)) = syntax
            .returned_callable(factory, bytes, &mut self.work, self.cancellation)
            .map_err(failure)?
        {
            return Ok(self
                .frame
                .written_callable(body, definition)
                .map(ReturnedCallable::Direct));
        }
        let Some(branch) = syntax
            .returned_boolean_callable(factory, bytes, &mut self.work, self.cancellation)
            .map_err(failure)?
        else {
            return Ok(None);
        };
        Ok((|| {
            let [no, yes] = branch.alternatives;
            let [declaration, test] = branch.selector;
            Some(ReturnedCallable::Boolean {
                argument: branch.argument,
                selector: [
                    self.frame.physical(declaration)?,
                    self.frame.physical(test)?,
                ],
                alternatives: [
                    self.frame.written_callable(no, None)?,
                    self.frame.written_callable(yes, None)?,
                ],
            })
        })())
    }

    fn object_factory_member(
        &mut self,
        factory: SourceSpan,
        selector: &str,
    ) -> Result<Option<Member<'a>>, FirstSliceError> {
        if !self.immutable_factory(factory)? {
            return Ok(None);
        }
        let file = factory.file();
        let Some((syntax, module)) = self
            .syntax
            .get(&file)
            .and_then(Option::as_ref)
            .zip(self.frame.modules.get(&file))
        else {
            return Ok(None);
        };
        let bytes = module.snapshot.content();
        let failure =
            |_| current_cancellation(self.cancellation).unwrap_or(FirstSliceError::Adapter);
        let Some(member) = syntax
            .returned_callable_member(factory, selector, bytes, &mut self.work, self.cancellation)
            .map_err(failure)?
        else {
            return Ok(None);
        };
        Ok((|| {
            let WrittenCallable {
                entity,
                body,
                definition,
            } = self
                .frame
                .written_callable(member.callable, member.definition)?;
            Some(Member {
                callable: entity,
                sources: [self.frame.physical(member.property)?, body],
                definition,
            })
        })())
    }
}

impl<'a> Frame<'a> {
    fn written_callable(
        &self,
        span: SourceSpan,
        written_name: Option<SourceSpan>,
    ) -> Option<WrittenCallable<'a>> {
        let entity = self.written_callables.get(&span).copied().flatten()?;
        let body = self.physical(span)?;
        if entity.evidence.source.as_ref() != Some(&body) {
            return None;
        }
        let definition = if let Some(name) = written_name {
            if entity.kind != EntityKind::Function || self.text(name)? != entity.canonical_name {
                return None;
            }
            Some(self.physical(name)?)
        } else {
            None
        };
        Some(WrittenCallable {
            entity,
            body,
            definition,
        })
    }
}

impl Binding {
    fn use_factory_invocation(&mut self, factory: FactoryCall) {
        self.sources.insert(factory.source);
        self.sources.extend(factory.binding.sources);
        self.parents.extend(factory.binding.parents);
    }
}
