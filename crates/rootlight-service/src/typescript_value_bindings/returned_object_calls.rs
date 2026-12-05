//! Resolves exact callables returned by immutable module functions.

use super::*;
use rootlight_adapter_treesitter::TypeScriptMemberCallableValue;

#[derive(Clone)]
pub(super) struct FactoryCall {
    pub(super) source: SourceRef,
    pub(super) binding: Binding,
    stable_value: bool,
}

#[derive(Clone)]
struct Member<'a> {
    callable: &'a EntityRecord,
    sources: [SourceRef; 2],
    definition: Option<SourceRef>,
    routes: Vec<FactoryCall>,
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
        alternatives: Box<[WrittenCallable<'a>; 2]>,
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
        let file = site.file;
        self.syntax(file)?;
        let Some(syntax) = self.syntax.get(&file).and_then(Option::as_ref) else {
            return Ok(());
        };
        let Some(scope) = syntax
            .invocation_owner(site.source.span(), &mut self.work, self.cancellation)
            .map_err(|_| {
                current_cancellation(self.cancellation).unwrap_or(FirstSliceError::Adapter)
            })?
        else {
            return Ok(());
        };
        let Some(source) = self.frame.physical(scope) else {
            return Ok(());
        };
        let current = site
            .enclosing
            .and_then(|id| self.frame.entities.get(&id).copied())
            .filter(|entity| {
                matches!(
                    entity.kind,
                    EntityKind::Function
                        | EntityKind::Method
                        | EntityKind::Closure
                        | EntityKind::Constructor
                ) && entity.evidence.source.as_ref() == Some(&source)
            });
        let owner = current.or_else(|| {
            self.frame
                .written_callables
                .get(&scope)
                .copied()
                .flatten()
                .filter(|entity| entity.evidence.source.as_ref() == Some(&source))
        });
        if let Some(owner) = owner {
            binding.call_owner = Some((owner.id, source));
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
            let value = self.read_returned_callable(&factory)?;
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
                    binding.callable =
                        Callable::Uncertain("typescript.conditional-factory-target-unavailable/1");
                    binding.sources.extend(selector);
                    for value in *alternatives {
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
                let [no, yes] = *alternatives;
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

    pub(super) fn bind_destructured_callable(
        &mut self,
        declaration: SourceSpan,
        binding: &mut Binding,
    ) -> Result<(), FirstSliceError> {
        self.bind_returned_object_callable(declaration, binding)?;
        if !matches!(binding.callable, Callable::Unknown) {
            return Ok(());
        }
        let file = declaration.file();
        self.syntax(file)?;
        let Some(syntax) = self.syntax.get(&file).and_then(Option::as_ref) else {
            return Ok(());
        };
        let failure =
            |_| current_cancellation(self.cancellation).unwrap_or(FirstSliceError::Adapter);
        let Some(at) = syntax
            .destructured_input(declaration, &mut self.work, self.cancellation)
            .map_err(failure)?
        else {
            return Ok(());
        };
        let Some(read) = self
            .frame
            .site(at, OccurrenceRole::Read)
            .filter(|read| self.frame.physical(at).as_ref() == Some(&read.source))
        else {
            return Ok(());
        };
        let Some(parameter) = self
            .frame
            .resolved(read, RelationPredicate::Reads)
            .filter(|entity| entity.kind == EntityKind::Parameter)
        else {
            return Ok(());
        };
        let Some(origin) = parameter.evidence.source.as_ref().filter(|source| {
            source.span().file() == file
                && self.frame.physical(source.span()).as_ref() == Some(source)
        }) else {
            return Ok(());
        };
        binding.observe(read);
        binding.sources.insert(origin.clone());
        binding.parents.insert(FactRef::Entity(parameter.id));
        binding.callable = Callable::Uncertain("typescript.destructured-parameter-call/1");
        Ok(())
    }

    fn bind_returned_object_callable(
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
            let member = self.object_factory_member(&factory, key.1)?;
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
        for route in &member.routes {
            binding.use_factory_invocation(route.clone());
        }
        binding.use_factory_invocation(factory);
        Ok(())
    }

    pub(super) fn factory_invocation(
        &mut self,
        callee: SourceSpan,
    ) -> Result<Option<FactoryCall>, FirstSliceError> {
        if let Some(result) = self.returned_objects.calls.get(&callee) {
            return Ok(result.clone());
        }
        // A const factory initializer may refer back to the current call route.
        self.returned_objects.calls.insert(callee, None);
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
            EntityKind::Variable | EntityKind::Constant => {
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
                let mut binding = match self.named_factory_binding(name) {
                    Some(binding) => binding,
                    None => {
                        let Some(binding) = self
                            .named_value(name)?
                            .filter(|value| !value.overloads.is_empty())
                        else {
                            return Ok(None);
                        };
                        binding
                    }
                };
                match site.target {
                    OccurrenceTarget::Resolved { symbol } if symbol == binding.symbol => {}
                    OccurrenceTarget::Candidates {
                        completeness: CoverageStatus::Complete,
                        ..
                    } if !binding.overloads.is_empty()
                        && self
                            .frame
                            .candidate_targets(site, RelationPredicate::DispatchCandidate)
                            .as_ref()
                            == Some(&binding.overloads) => {}
                    OccurrenceTarget::Unresolved { .. }
                        if self.frame.edges.get(&site.id).is_none_or(Vec::is_empty)
                            || self.frame.unresolved_lexical_call(site, binding.symbol) => {}
                    _ => return Ok(None),
                }
                binding.sources.extend(self.frame.physical(statement));
                binding
            }
            _ => return Ok(None),
        };
        let owner = self.frame.entities[&binding.symbol];
        if matches!(owner.kind, EntityKind::Variable | EntityKind::Constant) {
            let Some(declaration) = owner
                .evidence
                .source
                .as_ref()
                .filter(|source| self.frame.physical(source.span()).as_ref() == Some(source))
            else {
                return Ok(None);
            };
            self.bind_const_callable(declaration.span(), &mut binding)?;
        }
        let Callable::Runtime(target) = binding.callable else {
            return Ok(None);
        };
        let stable_value = target != binding.symbol;
        let Some(source) = self
            .frame
            .entities
            .get(&target)
            .filter(|entity| matches!(entity.kind, EntityKind::Function | EntityKind::Closure))
            .and_then(|entity| entity.evidence.source.clone())
            .filter(|source| self.frame.physical(source.span()).as_ref() == Some(source))
        else {
            return Ok(None);
        };
        // The pending import pass can replace the call occurrence. Its source is
        // still exact, but derived facts must keep only parents that survive.
        binding.sources.insert(site.source.clone());
        if let Some(read) = read {
            binding.observe(read);
        }
        Ok(Some(FactoryCall {
            source,
            binding,
            stable_value,
        }))
    }

    pub(super) fn named_function_import(&self, name: SourceSpan) -> Option<Binding> {
        self.named_factory_binding(name)
            .filter(|value| self.frame.entities[&value.symbol].kind == EntityKind::Function)
    }

    fn named_factory_binding(&self, name: SourceSpan) -> Option<Binding> {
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
        if !matches!(
            target.kind,
            EntityKind::Function | EntityKind::Variable | EntityKind::Constant
        ) || self.frame.resolved(import, RelationPredicate::RefersTo)?.id != target.id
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
                    None,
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
        factory: &FactoryCall,
    ) -> Result<Option<ReturnedCallable<'a>>, FirstSliceError> {
        let span = factory.source.span();
        if !factory.stable_value && !self.immutable_factory(span)? {
            return Ok(None);
        }
        let file = span.file();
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
            .returned_callable(span, bytes, &mut self.work, self.cancellation)
            .map_err(failure)?
        {
            return Ok(self
                .frame
                .written_callable(body, definition)
                .map(ReturnedCallable::Direct));
        }
        let Some(branch) = syntax
            .returned_boolean_callable(span, bytes, &mut self.work, self.cancellation)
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
                alternatives: Box::new([
                    self.frame.written_callable(no, None)?,
                    self.frame.written_callable(yes, None)?,
                ]),
            })
        })())
    }

    fn object_factory_member(
        &mut self,
        factory: &FactoryCall,
        selector: &str,
    ) -> Result<Option<Member<'a>>, FirstSliceError> {
        let span = factory.source.span();
        if !factory.stable_value && !self.immutable_factory(span)? {
            return Ok(None);
        }
        if let Some(member) = self.direct_object_factory_member(factory, selector)? {
            return Ok(Some(member));
        }
        let Some(syntax) = self.syntax.get(&span.file()).and_then(Option::as_ref) else {
            return Ok(None);
        };
        let Some(callee) = syntax
            .forwarded_object_factory(span, &mut self.work, self.cancellation)
            .map_err(|_| {
                current_cancellation(self.cancellation).unwrap_or(FirstSliceError::Adapter)
            })?
        else {
            return Ok(None);
        };
        let Some(forwarded) = self.factory_invocation(callee)? else {
            return Ok(None);
        };
        if forwarded.source.span() == span {
            return Ok(None);
        }
        Ok(self
            .direct_object_factory_member(&forwarded, selector)?
            .map(|mut member| {
                member.routes.push(forwarded);
                member
            }))
    }

    fn direct_object_factory_member(
        &mut self,
        factory: &FactoryCall,
        selector: &str,
    ) -> Result<Option<Member<'a>>, FirstSliceError> {
        let span = factory.source.span();
        if !factory.stable_value && !self.immutable_factory(span)? {
            return Ok(None);
        }
        let file = span.file();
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
            .returned_callable_member(span, selector, bytes, &mut self.work, self.cancellation)
            .map_err(failure)?
        else {
            return Ok(None);
        };
        let Some(key) = self.frame.physical(member.property) else {
            return Ok(None);
        };
        let (value, routes) = match member.value {
            TypeScriptMemberCallableValue::Body {
                callable,
                definition,
            } => {
                let Some(value) = self.frame.written_callable(callable, definition) else {
                    return Ok(None);
                };
                (value, Vec::new())
            }
            TypeScriptMemberCallableValue::Invocation { callee } => {
                let Some(call) = self.factory_invocation(callee)? else {
                    return Ok(None);
                };
                let Some(ReturnedCallable::Direct(value)) = self.read_returned_callable(&call)?
                else {
                    return Ok(None);
                };
                (value, vec![call])
            }
        };
        Ok(Some(Member {
            callable: value.entity,
            sources: [key, value.body],
            definition: value.definition,
            routes,
        }))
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
