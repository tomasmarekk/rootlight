//! Resolves source-owned imports and value uses in the complete TypeScript frame.

use rootlight_adapter_treesitter::{
    TypeScriptDefaultValue, TypeScriptValueImport, TypeScriptValueSyntax,
};
use rootlight_adapters::{ProjectModuleResolution, SemanticProjectLanguage};
use rootlight_ir::{ContainerRef, EvidenceKind, FactRef, OccurrenceTarget, RelationEndpoint};

use super::{typescript_star_exports::Module, *};

mod assigned_module_calls;
mod captured_callables;
mod class_fields;
mod indexed_accessors;
mod returned_object_calls;
mod vitest_setup_bindings;

const RULE: &str = "typescript.written-value-binding/7";
const DYNAMIC_RULE: &str = "typescript.written-dynamic-import/1";
const CONDITIONAL_CALL_RULE: &str = "typescript.conditional-call-target-unavailable/1";
const PARAMETER_CALL_RULE: &str = "typescript.parameter-call-target-unavailable/1";
const VARIABLE_CALL_RULE: &str = "typescript.lexical-value-dispatch-unknown/1";
const ASSIGNED_CALL_RULE: &str = "typescript.assigned-callable-target-unavailable/1";
const PRODUCER: &str = "rootlight-typescript-value-bindings";
pub(super) const REVISION: &[u8] = b"typescript.written-value-binding/22";
const MAX_FORWARD_DEPTH: usize = 64;
const DYNAMIC_IMPORT: &str = "typescript.dynamic_import_literal.import";

type Sites<'a> = BTreeMap<(SourceSpan, OccurrenceRole), Option<&'a OccurrenceRecord>>;

struct Frame<'a> {
    modules: BTreeMap<FileId, Module<'a>>,
    entities: BTreeMap<SymbolId, &'a EntityRecord>,
    sites: Sites<'a>,
    edges: BTreeMap<FactId, Vec<&'a RelationRecord>>,
    caller_calls: BTreeMap<SourceSpan, Vec<&'a RelationRecord>>,
    file_imports: BTreeSet<SourceSpan>,
    default_values: BTreeMap<(SymbolId, SourceSpan), Option<SymbolId>>,
    written_callables: BTreeMap<SourceSpan, Option<&'a EntityRecord>>,
    enum_members: BTreeMap<(SymbolId, &'a str), Option<SymbolId>>,
}

impl<'a> Frame<'a> {
    fn new(
        document: &'a NormalizedIrDocument,
        sources: &'a [RustSourceInput],
        cancellation: &Cancellation,
    ) -> Result<Self, FirstSliceError> {
        let modules = typescript_star_exports::owned_modules(document, sources, cancellation)?;
        let entities = document
            .entities
            .iter()
            .map(|entity| (entity.id, entity))
            .collect::<BTreeMap<_, _>>();
        let mut default_values = BTreeMap::new();
        let mut written_callables = BTreeMap::new();
        let mut enum_members = BTreeMap::new();
        for entity in &document.entities {
            check_cancellation(cancellation)?;
            if entity.language == "typescript"
                && matches!(
                    entity.kind,
                    EntityKind::Closure | EntityKind::Function | EntityKind::Method
                )
                && let Some(source) = &entity.evidence.source
            {
                written_callables
                    .entry(source.span())
                    .and_modify(|slot| *slot = None)
                    .or_insert(Some(entity));
            }
            let Some(ContainerRef::Entity(owner)) = entity.container else {
                continue;
            };
            if let Some(source) = &entity.evidence.source
                && entity.canonical_name == "default"
                && matches!(entity.kind, EntityKind::Export | EntityKind::Function)
            {
                default_values
                    .entry((owner, source.span()))
                    .and_modify(|slot| *slot = None)
                    .or_insert(Some(entity.id));
            }
            if entity.kind == EntityKind::Constant
                && entities
                    .get(&owner)
                    .is_some_and(|parent| parent.kind == EntityKind::Enum)
            {
                enum_members
                    .entry((owner, entity.canonical_name.as_str()))
                    .and_modify(|slot| *slot = None)
                    .or_insert(Some(entity.id));
            }
        }
        let mut sites = BTreeMap::new();
        for site in &document.occurrences {
            check_cancellation(cancellation)?;
            if modules.contains_key(&site.file)
                && matches!(
                    site.role,
                    OccurrenceRole::Definition
                        | OccurrenceRole::Read
                        | OccurrenceRole::Write
                        | OccurrenceRole::Reference
                        | OccurrenceRole::ImportUse
                        | OccurrenceRole::CallSite
                )
            {
                sites
                    .entry((site.source.span(), site.role))
                    .and_modify(|slot| *slot = None)
                    .or_insert(Some(site));
            }
        }
        let mut edges = BTreeMap::<_, Vec<_>>::new();
        let mut caller_calls = BTreeMap::<_, Vec<_>>::new();
        let mut file_imports = BTreeSet::new();
        for edge in &document.relations {
            check_cancellation(cancellation)?;
            if let RelationEndpoint::File(file) = edge.subject
                && edge.predicate == RelationPredicate::Imports
                && let Some(source) = &edge.evidence.source
                && source.span().file() == file
            {
                file_imports.insert(source.span());
            }
            if let RelationEndpoint::Occurrence(id) = edge.subject {
                edges.entry(id).or_default().push(edge);
            } else if edge.predicate == RelationPredicate::Calls
                && let Some(source) = &edge.evidence.source
                && modules.contains_key(&source.span().file())
            {
                caller_calls.entry(source.span()).or_default().push(edge);
            }
        }
        Ok(Self {
            modules,
            entities,
            sites,
            edges,
            caller_calls,
            file_imports,
            default_values,
            written_callables,
            enum_members,
        })
    }

    fn site(&self, span: SourceSpan, role: OccurrenceRole) -> Option<&'a OccurrenceRecord> {
        self.sites.get(&(span, role)).copied().flatten()
    }

    fn resolved(
        &self,
        site: &OccurrenceRecord,
        predicate: RelationPredicate,
    ) -> Option<&'a EntityRecord> {
        let OccurrenceTarget::Resolved { symbol } = site.target else {
            return None;
        };
        let [edge] = self.edges.get(&site.id)?.as_slice() else {
            return None;
        };
        if edge.predicate != predicate
            || edge.object != RelationEndpoint::Entity(symbol)
            || edge.evidence.source != site.evidence.source
        {
            return None;
        }
        self.entities.get(&symbol).copied()
    }

    fn unresolved_lexical_call(&self, site: &OccurrenceRecord, symbol: SymbolId) -> bool {
        if !matches!(site.target, OccurrenceTarget::Unresolved { .. })
            || !self.entities.get(&symbol).is_some_and(|entity| {
                matches!(entity.kind, EntityKind::Variable | EntityKind::Constant)
            })
        {
            return false;
        }
        let Some([edge]) = self.edges.get(&site.id).map(Vec::as_slice) else {
            return false;
        };
        edge.predicate == RelationPredicate::Calls
            && edge.object == RelationEndpoint::Entity(symbol)
            && edge.provenance == site.provenance
            && edge.evidence.source == site.evidence.source
    }

    fn candidate_targets(
        &self,
        site: &OccurrenceRecord,
        predicate: RelationPredicate,
    ) -> Option<BTreeSet<SymbolId>> {
        let OccurrenceTarget::Candidates {
            symbols,
            total_count,
            ..
        } = &site.target
        else {
            return None;
        };
        let edges = self.edges.get(&site.id)?;
        if edges.len() != usize::try_from(*total_count).ok()? {
            return None;
        }
        let mut result = BTreeSet::new();
        for edge in edges {
            let RelationEndpoint::Entity(target) = edge.object else {
                return None;
            };
            if edge.predicate != predicate
                || edge.evidence.source != site.evidence.source
                || !result.insert(target)
            {
                return None;
            }
        }
        symbols
            .iter()
            .all(|symbol| result.contains(symbol))
            .then_some(result)
    }

    fn physical(&self, span: SourceSpan) -> Option<SourceRef> {
        let module = self.modules.get(&span.file())?;
        if span.start_byte() >= span.end_byte() || span.end_byte() > module.source.span().end_byte()
        {
            return None;
        }
        Some(SourceRef::new(
            module.source.repository(),
            module.source.generation(),
            span,
            module.source.content_hash(),
            None,
        ))
    }

    fn text(&self, span: SourceSpan) -> Option<&'a str> {
        let bytes = self.modules.get(&span.file())?.snapshot.content();
        std::str::from_utf8(bytes.get(
            usize::try_from(span.start_byte()).ok()?..usize::try_from(span.end_byte()).ok()?,
        )?)
        .ok()
    }
}

#[derive(Clone)]
struct Binding {
    symbol: SymbolId,
    callable: Callable,
    call_owner: Option<(SymbolId, SourceRef)>,
    overloads: BTreeSet<SymbolId>,
    sources: BTreeSet<SourceRef>,
    parents: BTreeSet<FactRef>,
}

#[derive(Clone, Copy)]
enum Callable {
    Unknown,
    Signature,
    Runtime(SymbolId),
    RuntimeCandidate(SymbolId, &'static str),
    Uncertain(&'static str),
}

#[derive(Clone)]
struct FactoryReturn<'a> {
    site: &'a OccurrenceRecord,
    factory: SourceRef,
    expression: SourceRef,
}

impl Binding {
    fn new(entity: &EntityRecord, source: SourceRef) -> Self {
        Self {
            symbol: entity.id,
            callable: if entity.kind == EntityKind::Function {
                Callable::Runtime(entity.id)
            } else {
                Callable::Unknown
            },
            call_owner: None,
            overloads: BTreeSet::new(),
            sources: BTreeSet::from([source]),
            parents: BTreeSet::from([FactRef::Entity(entity.id)]),
        }
    }

    fn observe(&mut self, site: &OccurrenceRecord) {
        self.sources.insert(site.source.clone());
        self.parents.insert(FactRef::Fact(site.id));
    }

    fn use_factory_return(&mut self, result: FactoryReturn<'_>, target: SymbolId) {
        self.callable = Callable::Runtime(target);
        self.sources.extend([result.factory, result.expression]);
        self.parents.insert(FactRef::Entity(target));
        self.observe(result.site);
    }
}

struct UnprovedCall<'a> {
    entity: &'a EntityRecord,
    witness: SourceRef,
    rule: &'static str,
    writes: Vec<&'a OccurrenceRecord>,
    derivation: Option<Binding>,
}

struct Resolver<'a, 'source> {
    frame: Frame<'a>,
    routes: &'a TypeScriptProjectRoutes<'source>,
    syntax: BTreeMap<FileId, Option<TypeScriptValueSyntax>>,
    defaults: BTreeMap<FileId, Option<Binding>>,
    factory_returns: BTreeMap<SourceSpan, Option<FactoryReturn<'a>>>,
    returned_objects: returned_object_calls::ReturnedObjects<'a>,
    assigned_callables: BTreeMap<SymbolId, Option<assigned_module_calls::WrittenAssignment<'a>>>,
    module_targets: BTreeMap<SourceSpan, Option<FileId>>,
    resolution: ProjectModuleResolution,
    work: usize,
    cancellation: &'a Cancellation,
}

impl<'a> Resolver<'a, '_> {
    fn syntax(&mut self, file: FileId) -> Result<Option<&TypeScriptValueSyntax>, FirstSliceError> {
        if let std::collections::btree_map::Entry::Vacant(entry) = self.syntax.entry(file) {
            let syntax = if let (Some(module), Some((hash, routes))) =
                (self.frame.modules.get(&file), self.routes.get(&file))
                && module.source.content_hash() == *hash
            {
                routes
                    .value_syntax(
                        module.snapshot.content(),
                        module.file.path.ends_with(".tsx"),
                        &mut self.work,
                        self.cancellation,
                    )
                    .map_err(|_| {
                        current_cancellation(self.cancellation).unwrap_or(FirstSliceError::Adapter)
                    })?
            } else {
                None
            };
            entry.insert(syntax);
        }
        Ok(self.syntax.get(&file).and_then(Option::as_ref))
    }

    fn queued_callable(
        &mut self,
        call: &OccurrenceRecord,
    ) -> Result<Option<(Binding, SymbolId)>, FirstSliceError> {
        let span = call.source.span();
        if self
            .frame
            .text(span)
            .is_none_or(|text| !text.ends_with(']') || !text.contains('['))
            || self.frame.physical(span).as_ref() != Some(&call.source)
        {
            return Ok(None);
        }
        let file = call.file;
        self.syntax(file)?;
        let Some(syntax) = self.syntax.get(&file).and_then(Option::as_ref) else {
            return Ok(None);
        };
        let Some(module) = self.frame.modules.get(&file) else {
            return Ok(None);
        };
        let Some(proof) = syntax
            .queued_argument_call(
                span,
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
        let Some(source) = self.frame.physical(proof.callable) else {
            return Ok(None);
        };
        let mut callables = self.frame.entities.values().copied().filter(|entity| {
            matches!(entity.kind, EntityKind::Closure | EntityKind::Function)
                && entity.evidence.source.as_ref() == Some(&source)
        });
        let (Some(callable), None) = (callables.next(), callables.next()) else {
            return Ok(None);
        };
        let Some(owner) = call
            .enclosing
            .and_then(|id| self.frame.entities.get(&id))
            .filter(|entity| matches!(entity.kind, EntityKind::Function | EntityKind::Method))
        else {
            return Ok(None);
        };
        let Some(owner_source) = owner.evidence.source.as_ref().filter(|extent| {
            extent.span().file() == file
                && extent.content_hash() == call.source.content_hash()
                && extent.span().start_byte() <= span.start_byte()
                && extent.span().end_byte() >= span.end_byte()
        }) else {
            return Ok(None);
        };
        let mut binding = Binding::new(callable, source);
        binding.callable = Callable::Runtime(callable.id);
        binding.sources.insert(owner_source.clone());
        binding.parents.insert(FactRef::Entity(owner.id));
        for (binder, reads) in [
            (proof.queue, proof.queue_uses.as_slice()),
            (proof.snapshot, proof.snapshot_uses.as_slice()),
        ] {
            let Some(definition) = self.frame.site(binder, OccurrenceRole::Definition) else {
                return Ok(None);
            };
            let OccurrenceTarget::Resolved { symbol } = definition.target else {
                return Ok(None);
            };
            if self
                .frame
                .entities
                .get(&symbol)
                .is_none_or(|entity| entity.kind != EntityKind::Variable)
                || self.frame.physical(binder).as_ref() != Some(&definition.source)
            {
                return Ok(None);
            }
            binding.observe(definition);
            for occurrence in reads {
                check_cancellation(self.cancellation)?;
                for (role, predicate) in [
                    (OccurrenceRole::Reference, RelationPredicate::RefersTo),
                    (OccurrenceRole::Read, RelationPredicate::Reads),
                ] {
                    let Some(site) = self.frame.site(*occurrence, role).filter(|site| {
                        self.frame
                            .resolved(site, predicate)
                            .is_some_and(|entity| entity.id == symbol)
                            && self.frame.physical(site.source.span()).as_ref()
                                == Some(&site.source)
                    }) else {
                        return Ok(None);
                    };
                    binding.observe(site);
                }
            }
        }
        Ok(Some((binding, owner.id)))
    }

    fn import_binding(
        &mut self,
        import: &EntityRecord,
    ) -> Result<Option<TypeScriptValueImport>, FirstSliceError> {
        let Some(source) = import
            .evidence
            .source
            .as_ref()
            .filter(|_| import.kind == EntityKind::Import)
        else {
            return Ok(None);
        };
        let span = source.span();
        if self.frame.physical(span).as_ref() != Some(source) {
            return Ok(None);
        }
        Ok(self
            .syntax(span.file())?
            .and_then(|syntax| syntax.import_binding(span)))
    }

    fn target_module(
        &mut self,
        import: TypeScriptValueImport,
    ) -> Result<Option<FileId>, FirstSliceError> {
        let statement = import.statement();
        if let Some(target) = self.module_targets.get(&statement) {
            return Ok(*target);
        }
        let file = statement.file();
        let Some((_, routes)) = self.routes.get(&file) else {
            return Ok(None);
        };
        let mut matches = routes
            .authored_exports()
            .iter()
            .filter(|route| route.import == Some(statement));
        let (Some(route), None) = (matches.next(), matches.next()) else {
            return Ok(None);
        };
        let target = self.resolve_module(file, route.module)?;
        self.module_targets.insert(statement, target);
        Ok(target)
    }

    fn resolve_module(
        &mut self,
        file: FileId,
        specifier: &str,
    ) -> Result<Option<FileId>, FirstSliceError> {
        let Some(module) = self.frame.modules.get(&file) else {
            return Ok(None);
        };
        let result = self.resolution.typescript_native_targets(
            &module.file.path,
            specifier,
            self.frame
                .modules
                .values()
                .map(|input| (input.file.id, input.file.path.as_str())),
            || {
                check_cancellation(self.cancellation)?;
                self.work = self
                    .work
                    .checked_sub(self.frame.modules.len())
                    .ok_or(FirstSliceError::Limits)?;
                Ok(())
            },
        );
        let target = match result {
            Ok(targets) => match targets.as_slice() {
                [id] if *id != file => Some(*id),
                _ => None,
            },
            Err(FirstSliceError::Limits) => None,
            Err(error) => return Err(error),
        };
        Ok(target)
    }

    fn dynamic_module(
        &mut self,
        site: &OccurrenceRecord,
        max_string_bytes: usize,
    ) -> Result<Option<Binding>, FirstSliceError> {
        let span = site.source.span();
        let Some(host) = self.frame.modules.get(&site.file) else {
            return Ok(None);
        };
        if host.file.language != "typescript" || self.frame.file_imports.contains(&span) {
            return Ok(None);
        }
        let Some(text) = self.frame.text(span) else {
            return Ok(None);
        };
        if content_hash(text.as_bytes()) != site.syntactic_text_hash {
            return Ok(None);
        }
        let (Some(module), _) =
            rootlight_adapter_sdk::decode_ecmascript_string_literal_with_owned_limit(
                text,
                max_string_bytes,
                self.cancellation,
            )
            .map_err(|_| {
                current_cancellation(self.cancellation).unwrap_or(FirstSliceError::Adapter)
            })?
        else {
            return Ok(None);
        };
        if !self
            .resolution
            .supports_dynamic_specifier(&host.file.path, &module)
        {
            return Ok(None);
        }
        let Some(target) = self.resolve_module(site.file, &module)? else {
            return Ok(None);
        };
        let target = &self.frame.modules[&target];
        Ok(Some(Binding::new(
            self.frame.entities[&target.symbol],
            target.source.clone(),
        )))
    }

    fn imported_value(
        &mut self,
        import: TypeScriptValueImport,
        seen: &mut BTreeSet<FileId>,
    ) -> Result<Option<Binding>, FirstSliceError> {
        if let TypeScriptValueImport::Named { name, .. } = import {
            return self.named_value(name);
        }
        let Some(provider) = self.target_module(import)? else {
            return Ok(None);
        };
        if matches!(import, TypeScriptValueImport::Namespace(_)) {
            let module = &self.frame.modules[&provider];
            return Ok(Some(Binding::new(
                self.frame.entities[&module.symbol],
                module.source.clone(),
            )));
        }
        self.default(provider, seen)
    }

    fn named_value(&mut self, name: SourceSpan) -> Result<Option<Binding>, FirstSliceError> {
        let Some(reference) = self
            .frame
            .site(name, OccurrenceRole::Reference)
            .filter(|site| site.syntax_kind == "typescript.import_name.reference")
        else {
            return Ok(None);
        };
        let Some(import_use) = self
            .frame
            .site(name, OccurrenceRole::ImportUse)
            .filter(|site| {
                site.syntax_kind == reference.syntax_kind
                    && site.source == reference.source
                    && self.frame.physical(name).as_ref() == Some(&site.source)
            })
        else {
            return Ok(None);
        };
        let binding = if let Some(entity) =
            self.frame.resolved(reference, RelationPredicate::RefersTo)
            && self
                .frame
                .resolved(import_use, RelationPredicate::RefersTo)
                .map(|entity| entity.id)
                == Some(entity.id)
            && matches!(
                entity.kind,
                EntityKind::Class
                    | EntityKind::Constant
                    | EntityKind::Enum
                    | EntityKind::Export
                    | EntityKind::Function
                    | EntityKind::Module
                    | EntityKind::Namespace
                    | EntityKind::Variable
            ) {
            let Some(source) = entity
                .evidence
                .source
                .as_ref()
                .filter(|source| self.frame.physical(source.span()).as_ref() == Some(source))
            else {
                return Ok(None);
            };
            let mut binding = Binding::new(entity, source.clone());
            if entity.kind == EntityKind::Function {
                binding.callable = match self
                    .syntax(source.span().file())?
                    .and_then(|syntax| syntax.function_body(source.span()))
                {
                    Some(true) => Callable::Runtime(entity.id),
                    Some(false) => Callable::Signature,
                    None => Callable::Unknown,
                };
            } else if matches!(entity.kind, EntityKind::Variable | EntityKind::Constant) {
                self.bind_const_callable(source.span(), &mut binding)?;
                self.bind_written_assignment(source.span(), &mut binding)?;
                if matches!(binding.callable, Callable::Unknown) {
                    self.bind_destructured_callable(source.span(), &mut binding)?;
                }
            }
            Some(binding)
        } else {
            self.overload_implementation(reference, import_use)?
        };
        let Some(mut binding) = binding else {
            return Ok(None);
        };
        binding.observe(reference);
        binding.observe(import_use);
        Ok(Some(binding))
    }

    fn overload_implementation(
        &mut self,
        reference: &OccurrenceRecord,
        import_use: &OccurrenceRecord,
    ) -> Result<Option<Binding>, FirstSliceError> {
        if reference.target != import_use.target {
            return Ok(None);
        }
        let Some(targets) = self
            .frame
            .candidate_targets(reference, RelationPredicate::RefersTo)
        else {
            return Ok(None);
        };
        if targets.len() < 2
            || self
                .frame
                .candidate_targets(import_use, RelationPredicate::RefersTo)
                .as_ref()
                != Some(&targets)
        {
            return Ok(None);
        }
        let Some(declarations) = targets
            .iter()
            .map(|id| {
                let entity = *self.frame.entities.get(id)?;
                let source = entity.evidence.source.as_ref()?;
                (entity.kind == EntityKind::Function
                    && self.frame.physical(source.span()).as_ref() == Some(source))
                .then_some((entity, source))
            })
            .collect::<Option<Vec<_>>>()
        else {
            return Ok(None);
        };
        let (first, original) = declarations[0];
        let file = original.span().file();
        let owner = self.frame.modules[&file].symbol;
        if declarations.iter().any(|(entity, source)| {
            entity.container != Some(ContainerRef::Entity(owner))
                || source.span().file() != file
                || entity.canonical_name != first.canonical_name
        }) {
            return Ok(None);
        }
        let cancellation = self.cancellation;
        let Some(syntax) = self.syntax(file)? else {
            return Ok(None);
        };
        let mut implementation = None;
        for (entity, source) in &declarations {
            check_cancellation(cancellation)?;
            match syntax.function_body(source.span()) {
                Some(true) if implementation.is_none() => implementation = Some((*entity, *source)),
                Some(false) => {}
                _ => return Ok(None),
            }
        }
        let Some((function, source)) = implementation else {
            return Ok(None);
        };
        let mut binding = Binding::new(function, source.clone());
        binding.overloads = targets;
        for (entity, source) in declarations {
            binding.sources.insert(source.clone());
            binding.parents.insert(FactRef::Entity(entity.id));
        }
        Ok(Some(binding))
    }

    fn default(
        &mut self,
        file: FileId,
        seen: &mut BTreeSet<FileId>,
    ) -> Result<Option<Binding>, FirstSliceError> {
        if let Some(result) = self.defaults.get(&file) {
            return Ok(result.clone());
        }
        if seen.len() >= MAX_FORWARD_DEPTH || !seen.insert(file) {
            return Ok(None);
        }
        let result = self.default_operand(file, seen)?;
        seen.remove(&file);
        self.defaults.insert(file, result.clone());
        Ok(result)
    }

    fn default_operand(
        &mut self,
        file: FileId,
        seen: &mut BTreeSet<FileId>,
    ) -> Result<Option<Binding>, FirstSliceError> {
        self.syntax(file)?;
        let Some(syntax) = self.syntax.get(&file).and_then(Option::as_ref) else {
            return Ok(None);
        };
        match syntax
            .default_value(&mut self.work, self.cancellation)
            .map_err(|_| {
                current_cancellation(self.cancellation).unwrap_or(FirstSliceError::Adapter)
            })? {
            Some(TypeScriptDefaultValue::Identifier(name)) => {
                let Some(read) = self.frame.site(name, OccurrenceRole::Read) else {
                    return Ok(None);
                };
                let Some(entity) = self.frame.resolved(read, RelationPredicate::Reads) else {
                    return Ok(None);
                };
                let mut binding = if entity.kind == EntityKind::Import {
                    let Some(import) = self.import_binding(entity)? else {
                        return Ok(None);
                    };
                    let Some(mut binding) = self.imported_value(import, seen)? else {
                        return Ok(None);
                    };
                    binding.parents.insert(FactRef::Entity(entity.id));
                    binding
                        .sources
                        .extend(self.frame.physical(import.statement()));
                    binding
                } else if let Some(declaration) = entity.evidence.source.as_ref()
                    && declaration.span().file() == file
                {
                    let mut binding = Binding::new(entity, declaration.clone());
                    if matches!(entity.kind, EntityKind::Variable | EntityKind::Constant)
                        && self.frame.physical(declaration.span()).as_ref() == Some(declaration)
                    {
                        self.bind_const_callable(declaration.span(), &mut binding)?;
                        self.bind_written_assignment(declaration.span(), &mut binding)?;
                        if matches!(binding.callable, Callable::Unknown) {
                            self.bind_destructured_callable(declaration.span(), &mut binding)?;
                        }
                    }
                    binding
                } else {
                    return Ok(None);
                };
                binding.observe(read);
                Ok(Some(binding))
            }
            Some(TypeScriptDefaultValue::Declaration { source, name }) => {
                let Some(definition) = self.frame.site(name, OccurrenceRole::Definition) else {
                    return Ok(None);
                };
                let OccurrenceTarget::Resolved { symbol } = definition.target else {
                    return Ok(None);
                };
                let entity = self.frame.entities[&symbol];
                let scope = self.frame.modules[&file].symbol;
                if !matches!(entity.kind, EntityKind::Class | EntityKind::Function)
                    || entity.container != Some(ContainerRef::Entity(scope))
                {
                    return Ok(None);
                }
                let Some(origin) = self.frame.physical(source) else {
                    return Ok(None);
                };
                let mut binding = Binding::new(entity, origin);
                binding.observe(definition);
                Ok(Some(binding))
            }
            Some(TypeScriptDefaultValue::Expression { source, factory }) => {
                let module = &self.frame.modules[&file];
                let Some(symbol) = self
                    .frame
                    .default_values
                    .get(&(module.symbol, source))
                    .copied()
                    .flatten()
                else {
                    return Ok(None);
                };
                let Some(operand) = self.frame.physical(source) else {
                    return Ok(None);
                };
                let mut binding = Binding::new(self.frame.entities[&symbol], operand);
                if let Some(factory) = factory {
                    self.returned_function(factory, &mut binding)?;
                }
                Ok(Some(binding))
            }
            None => Ok(None),
        }
    }

    fn returned_function(
        &mut self,
        callee: SourceSpan,
        binding: &mut Binding,
    ) -> Result<(), FirstSliceError> {
        let Some(result) = self.factory_return(callee)? else {
            return Ok(());
        };
        let mut candidates = self.frame.entities.values().filter(|entity| {
            entity.kind == EntityKind::Function
                && entity.evidence.source.as_ref() == Some(&result.expression)
        });
        if let (Some(callable), None) = (candidates.next(), candidates.next()) {
            binding.use_factory_return(result, callable.id);
        }
        Ok(())
    }

    fn unproved_callable_source(
        &mut self,
        site: &OccurrenceRecord,
    ) -> Result<Option<UnprovedCall<'a>>, FirstSliceError> {
        let Some(entity) = self
            .frame
            .resolved(site, RelationPredicate::Calls)
            .filter(|entity| matches!(entity.kind, EntityKind::Parameter | EntityKind::Variable))
        else {
            return Ok(None);
        };
        let Some(source) = entity
            .evidence
            .source
            .as_ref()
            .filter(|source| self.frame.physical(source.span()).as_ref() == Some(source))
        else {
            return Ok(None);
        };
        let lexically_exact = || {
            [
                (OccurrenceRole::Reference, RelationPredicate::RefersTo),
                (OccurrenceRole::Read, RelationPredicate::Reads),
            ]
            .into_iter()
            .all(|(role, predicate)| {
                self.frame
                    .site(site.source.span(), role)
                    .is_some_and(|lexical| {
                        lexical.source == site.source
                            && self
                                .frame
                                .resolved(lexical, predicate)
                                .is_some_and(|target| target.id == entity.id)
                    })
            })
        };
        if entity.kind == EntityKind::Parameter {
            return Ok(lexically_exact().then(|| UnprovedCall {
                entity,
                witness: source.clone(),
                rule: PARAMETER_CALL_RULE,
                writes: Vec::new(),
                derivation: None,
            }));
        }
        let same_binding = lexically_exact();
        let declaration = source.span();
        let Some((extent, consequent, alternative)) = self
            .syntax(declaration.file())?
            .and_then(|syntax| syntax.const_conditional_initializer(declaration))
        else {
            if same_binding && declaration.file() == site.file {
                return self.assigned_call_alternatives(site, entity, declaration);
            }
            return Ok(None);
        };
        let (Some(consequent), Some(alternative)) =
            (self.frame.text(consequent), self.frame.text(alternative))
        else {
            return Ok(None);
        };
        if consequent == alternative {
            return Ok(None);
        }
        Ok(self.frame.physical(extent).map(|witness| UnprovedCall {
            entity,
            witness,
            rule: CONDITIONAL_CALL_RULE,
            writes: Vec::new(),
            derivation: None,
        }))
    }

    fn assigned_call_alternatives(
        &mut self,
        site: &OccurrenceRecord,
        entity: &'a EntityRecord,
        declaration: SourceSpan,
    ) -> Result<Option<UnprovedCall<'a>>, FirstSliceError> {
        let file = declaration.file();
        let Some(syntax) = self.syntax.get(&file).and_then(Option::as_ref) else {
            return Ok(None);
        };
        let Some(module) = self.frame.modules.get(&file) else {
            return Ok(None);
        };
        let Some((extent, writes)) = syntax
            .conditional_callable_writes(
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
        if extent.end_byte() >= site.source.span().start_byte() {
            return Ok(None);
        }
        let Some(witness) = self.frame.physical(extent) else {
            return Ok(None);
        };
        let Some(writes) = writes
            .into_iter()
            .map(|name| {
                let write = self.frame.site(name, OccurrenceRole::Write)?;
                (self
                    .frame
                    .resolved(write, RelationPredicate::Writes)
                    .is_some_and(|binding| binding.id == entity.id)
                    && self.frame.physical(name).as_ref() == Some(&write.source))
                .then_some(write)
            })
            .collect::<Option<Vec<_>>>()
        else {
            return Ok(None);
        };
        Ok(Some(UnprovedCall {
            entity,
            witness,
            rule: ASSIGNED_CALL_RULE,
            writes,
            derivation: None,
        }))
    }

    fn bind_const_callable(
        &mut self,
        declaration: SourceSpan,
        binding: &mut Binding,
    ) -> Result<(), FirstSliceError> {
        let Some(syntax) = self.syntax(declaration.file())? else {
            return Ok(());
        };
        let initializer = syntax.const_function_initializer(declaration);
        let factory = syntax.const_factory_callee(declaration);
        let call = syntax.const_call_initializer(declaration);
        if let Some(initializer) = initializer.and_then(|span| self.frame.physical(span)) {
            if let Some(entity) = self
                .frame
                .written_callables
                .get(&initializer.span())
                .copied()
                .flatten()
                .filter(|entity| entity.evidence.source.as_ref() == Some(&initializer))
            {
                binding.callable = Callable::Runtime(entity.id);
            }
            binding.sources.insert(initializer);
        } else if let Some(factory) = factory
            && !self.bind_returned_callable(factory, binding)?
            && let Some(result) = self.factory_return(factory)?
        {
            binding.sources.extend([result.factory, result.expression]);
            binding.observe(result.site);
        }
        if matches!(binding.callable, Callable::Unknown)
            && let Some(call) = call.and_then(|span| self.frame.physical(span))
        {
            binding.sources.insert(call);
            binding.callable =
                Callable::Uncertain("typescript.factory-result-target-unavailable/1");
        }
        Ok(())
    }

    fn local_written_callable(
        &mut self,
        site: &OccurrenceRecord,
    ) -> Result<Option<Binding>, FirstSliceError> {
        let Some(variable) = self
            .frame
            .resolved(site, RelationPredicate::Calls)
            .filter(|entity| entity.kind == EntityKind::Variable)
        else {
            return Ok(None);
        };
        let Some(declaration) = variable.evidence.source.as_ref().filter(|source| {
            source.span().file() == site.file
                && self.frame.physical(source.span()).as_ref() == Some(source)
        }) else {
            return Ok(None);
        };
        let span = site.source.span();
        let same_binding = |role, predicate| {
            self.frame.site(span, role).filter(|occurrence| {
                occurrence.source == site.source
                    && self
                        .frame
                        .resolved(occurrence, predicate)
                        .is_some_and(|entity| entity.id == variable.id)
            })
        };
        let Some(read) = same_binding(OccurrenceRole::Read, RelationPredicate::Reads) else {
            return Ok(None);
        };
        let Some(reference) = same_binding(OccurrenceRole::Reference, RelationPredicate::RefersTo)
        else {
            return Ok(None);
        };
        let mut binding = Binding::new(variable, declaration.clone());
        self.bind_const_callable(declaration.span(), &mut binding)?;
        self.bind_written_assignment(declaration.span(), &mut binding)?;
        if matches!(binding.callable, Callable::Unknown) {
            self.bind_destructured_callable(declaration.span(), &mut binding)?;
        }
        binding.observe(read);
        binding.observe(reference);
        self.bind_call_owner(site, &mut binding)?;
        Ok(Some(binding))
    }

    fn factory_return(
        &mut self,
        callee: SourceSpan,
    ) -> Result<Option<FactoryReturn<'a>>, FirstSliceError> {
        if let Some(result) = self.factory_returns.get(&callee) {
            return Ok(result.clone());
        }
        let result = self.read_factory_return(callee)?;
        self.factory_returns.insert(callee, result.clone());
        Ok(result)
    }

    fn read_factory_return(
        &mut self,
        callee: SourceSpan,
    ) -> Result<Option<FactoryReturn<'a>>, FirstSliceError> {
        let Some(site) = self.frame.site(callee, OccurrenceRole::CallSite) else {
            return Ok(None);
        };
        let Some(factory) = self
            .frame
            .resolved(site, RelationPredicate::Calls)
            .filter(|entity| entity.kind == EntityKind::Function)
            .and_then(|entity| entity.evidence.source.clone())
            .filter(|source| self.frame.physical(source.span()).as_ref() == Some(source))
        else {
            return Ok(None);
        };
        let file = factory.span().file();
        self.syntax(file)?;
        let Some(syntax) = self.syntax.get(&file).and_then(Option::as_ref) else {
            return Ok(None);
        };
        let returned = syntax
            .returned_function(factory.span(), &mut self.work, self.cancellation)
            .map_err(|_| {
                current_cancellation(self.cancellation).unwrap_or(FirstSliceError::Adapter)
            })?;
        Ok(returned
            .and_then(|span| self.frame.physical(span))
            .map(|expression| FactoryReturn {
                site,
                factory,
                expression,
            }))
    }

    fn member_value(&mut self, name: SourceSpan) -> Result<Option<Binding>, FirstSliceError> {
        let Some(receiver) = self
            .syntax(name.file())?
            .and_then(|syntax| syntax.member_receiver(name))
        else {
            return Ok(None);
        };
        let Some((receiver_site, local)) = self
            .frame
            .site(receiver, OccurrenceRole::Read)
            .and_then(|site| {
                self.frame
                    .resolved(site, RelationPredicate::Reads)
                    .map(|target| (site, target))
            })
            .or_else(|| {
                let site = self.frame.site(receiver, OccurrenceRole::Reference)?;
                Some((
                    site,
                    self.frame.resolved(site, RelationPredicate::RefersTo)?,
                ))
            })
        else {
            return Ok(None);
        };
        if matches!(local.kind, EntityKind::Variable | EntityKind::Constant) {
            return self.local_object_member(name, receiver_site, local);
        }
        let Some(TypeScriptValueImport::Named { name: remote, .. }) = self.import_binding(local)?
        else {
            return Ok(None);
        };
        let Some(owner) = self
            .named_value(remote)?
            .filter(|binding| self.frame.entities[&binding.symbol].kind == EntityKind::Enum)
        else {
            return Ok(None);
        };
        let Some(member) = self
            .frame
            .text(name)
            .and_then(|written| {
                rootlight_adapter_sdk::canonical_ecmascript_identifier(written, 256)
            })
            .and_then(|written| {
                self.frame
                    .enum_members
                    .get(&(owner.symbol, written.as_ref()))
                    .copied()
                    .flatten()
            })
        else {
            return Ok(None);
        };
        let target = self.frame.entities[&member];
        let Some(source) = target
            .evidence
            .source
            .as_ref()
            .filter(|source| self.frame.physical(source.span()).as_ref() == Some(source))
        else {
            return Ok(None);
        };
        let mut binding = Binding::new(target, source.clone());
        binding.sources.extend(owner.sources);
        binding.parents.extend(owner.parents);
        binding.parents.insert(FactRef::Entity(local.id));
        binding.observe(receiver_site);
        Ok(Some(binding))
    }

    fn local_object_member(
        &mut self,
        name: SourceSpan,
        receiver: &OccurrenceRecord,
        local: &EntityRecord,
    ) -> Result<Option<Binding>, FirstSliceError> {
        let Some(declared) = local.evidence.source.as_ref().filter(|source| {
            source.span().file() == name.file()
                && self.frame.physical(source.span()).as_ref() == Some(source)
        }) else {
            return Ok(None);
        };
        let Some(written) = self
            .frame
            .text(name)
            .and_then(|text| rootlight_adapter_sdk::canonical_ecmascript_identifier(text, 256))
        else {
            return Ok(None);
        };
        let snapshot = self.frame.modules[&name.file()].snapshot;
        let source = snapshot.content();
        self.syntax(name.file())?;
        let Some(tree) = self.syntax.get(&name.file()).and_then(Option::as_ref) else {
            return Ok(None);
        };
        let found = tree
            .const_object_property(
                declared.span(),
                |span| {
                    let (Ok(start), Ok(end)) = (
                        usize::try_from(span.start_byte()),
                        usize::try_from(span.end_byte()),
                    ) else {
                        return false;
                    };
                    source
                        .get(start..end)
                        .and_then(|raw| std::str::from_utf8(raw).ok())
                        .and_then(|text| {
                            rootlight_adapter_sdk::canonical_ecmascript_identifier(text, 256)
                        })
                        .is_some_and(|key| key == written)
                },
                &mut self.work,
                self.cancellation,
            )
            .map_err(|_| {
                current_cancellation(self.cancellation).unwrap_or(FirstSliceError::Adapter)
            })?;
        let Some((object, name)) = found else {
            return Ok(None);
        };
        let Some(definition) = self.frame.site(name, OccurrenceRole::Definition) else {
            return Ok(None);
        };
        let OccurrenceTarget::Resolved { symbol } = definition.target else {
            return Ok(None);
        };
        let entity = self.frame.entities[&symbol];
        let Some(ContainerRef::Entity(owner)) = entity.container else {
            return Ok(None);
        };
        let Some(shape) = self.frame.entities.get(&owner) else {
            return Ok(None);
        };
        let Some(object_source) = self.frame.physical(object) else {
            return Ok(None);
        };
        let exact_owner = shape.kind == EntityKind::Struct
            && shape.evidence.source.as_ref() == Some(&object_source);
        if !matches!(entity.kind, EntityKind::Field | EntityKind::Method)
            || !(exact_owner || (entity.kind == EntityKind::Method && owner == local.id))
        {
            return Ok(None);
        }
        let mut binding = Binding::new(entity, object_source);
        binding.sources.insert(declared.clone());
        binding
            .parents
            .extend([FactRef::Entity(local.id), FactRef::Entity(owner)]);
        binding.observe(receiver);
        binding.observe(definition);
        Ok(Some(binding))
    }
}

pub(super) fn referenced_facts(
    document: &NormalizedIrDocument,
    cancellation: &Cancellation,
) -> Result<BTreeSet<FactId>, FirstSliceError> {
    let mut protected = BTreeSet::new();
    for producer in &document.provenance {
        check_cancellation(cancellation)?;
        protected.extend(producer.derivation_parents.iter().filter_map(fact_id));
    }
    let evidence = document
        .files
        .iter()
        .map(|record| &record.evidence)
        .chain(document.entities.iter().map(|record| &record.evidence))
        .chain(document.occurrences.iter().map(|record| &record.evidence))
        .chain(
            document
                .source_mappings
                .iter()
                .map(|record| &record.evidence),
        )
        .chain(
            document
                .coverage_records
                .iter()
                .map(|record| &record.evidence),
        )
        .chain(
            document
                .skipped_regions
                .iter()
                .map(|record| &record.evidence),
        )
        .chain(document.diagnostics.iter().map(|record| &record.evidence))
        .chain(document.extensions.iter().map(|record| &record.evidence));
    for record in evidence {
        check_cancellation(cancellation)?;
        protected.extend(record.derivation.iter().filter_map(fact_id));
    }
    for edge in &document.relations {
        check_cancellation(cancellation)?;
        let subject = match edge.subject {
            RelationEndpoint::Occurrence(id) => Some(id),
            _ => None,
        };
        protected.extend(
            edge.evidence
                .derivation
                .iter()
                .filter_map(fact_id)
                .filter(|id| Some(*id) != subject),
        );
        if let RelationEndpoint::Occurrence(id) = edge.object {
            protected.insert(id);
        }
    }
    Ok(protected)
}

fn fact_id(reference: &FactRef) -> Option<FactId> {
    match reference {
        FactRef::Fact(id) => Some(*id),
        _ => None,
    }
}

fn value_provenance(
    frame: &Frame<'_>,
    old: &OccurrenceRecord,
    rule: &str,
    evidence: BTreeSet<SourceRef>,
    parents: BTreeSet<FactRef>,
) -> Result<ProvenanceRecord, FirstSliceError> {
    let inputs = evidence
        .iter()
        .filter_map(|source| frame.modules.get(&source.span().file()))
        .map(|module| module.source.clone())
        .collect::<BTreeSet<_>>();
    let context = first_slice_build_context();
    let mut provenance = ProvenanceRecord {
        id: FactId::from_bytes([0; 20]),
        repository: old.repository,
        generation: old.generation,
        producer_kind: ProducerKind::Rule,
        producer: ProducerIdentity::new(PRODUCER, "6", context)
            .map_err(|_| FirstSliceError::Identity)?,
        binary_digest: content_hash(rule.as_bytes()),
        frontend_version: None,
        language: "typescript".into(),
        tier: AnalysisTier::TierD,
        build_context: BuildContextIdentity::new(context),
        input_sources: inputs.into_iter().collect(),
        evidence_sources: evidence.into_iter().collect(),
        derivation_parents: parents.into_iter().collect(),
        rule: Some(rule.into()),
    };
    provenance.id =
        derive_provenance_record_id(&provenance).map_err(|_| FirstSliceError::Identity)?;
    Ok(provenance)
}

struct Changes {
    removed: NormalizedIrDocument,
    added: NormalizedIrDocument,
    protected: BTreeSet<FactId>,
    changed: BTreeSet<FactId>,
    producers: BTreeSet<FactId>,
}

impl Changes {
    fn owns_local_reference_edges(
        &self,
        edges: &[&RelationRecord],
        source: Option<&SourceRef>,
        local: SymbolId,
        overloads: &BTreeSet<SymbolId>,
    ) -> bool {
        let mut targets = BTreeSet::new();
        for edge in edges {
            let RelationEndpoint::Entity(target) = edge.object else {
                return false;
            };
            if edge.predicate != RelationPredicate::RefersTo
                || edge.evidence.source.as_ref() != source
                || self.protected.contains(&edge.id)
                || !targets.insert(target)
            {
                return false;
            }
        }
        targets.remove(&local) && (targets.is_empty() || targets == *overloads)
    }

    fn withdraw_unproved_call(
        &mut self,
        frame: &Frame<'_>,
        old: &OccurrenceRecord,
        proof: UnprovedCall<'_>,
    ) -> Result<(), FirstSliceError> {
        let UnprovedCall {
            entity,
            witness,
            rule,
            writes,
            derivation,
        } = proof;
        if self.protected.contains(&old.id)
            || self.changed.contains(&old.id)
            || frame.physical(old.source.span()).as_ref() != Some(&old.source)
        {
            return Ok(());
        }
        let Some(edges) = frame.edges.get(&old.id) else {
            return Ok(());
        };
        let caller_calls = frame
            .caller_calls
            .get(&old.source.span())
            .into_iter()
            .flatten()
            .copied()
            .filter(|edge| {
                old.enclosing.map(RelationEndpoint::Entity) == Some(edge.subject)
                    && edge.object == RelationEndpoint::Entity(entity.id)
                    && edge.provenance == old.provenance
                    && edge.evidence.source == old.evidence.source
            })
            .collect::<Vec<_>>();
        if edges
            .iter()
            .copied()
            .chain(caller_calls.iter().copied())
            .any(|edge| self.protected.contains(&edge.id) || edge.provenance != old.provenance)
        {
            return Ok(());
        }
        let mut evidence: BTreeSet<_> = [old.source.clone(), witness]
            .into_iter()
            .chain(entity.evidence.source.clone())
            .chain(writes.iter().map(|write| write.source.clone()))
            .collect();
        let mut parents: BTreeSet<_> = [FactRef::Entity(entity.id)]
            .into_iter()
            .chain(writes.iter().map(|write| FactRef::Fact(write.id)))
            .collect();
        if let Some(derivation) = derivation {
            evidence.extend(derivation.sources);
            parents.extend(derivation.parents);
        }
        let provenance = value_provenance(frame, old, rule, evidence, parents)?;
        let mut site = old.clone();
        site.syntax_kind = "typescript.unproved_invocation.call".into();
        site.target = OccurrenceTarget::Unresolved {
            text_hash: old.syntactic_text_hash,
        };
        site.confidence =
            rootlight_ir::Confidence::new(0).map_err(|_| FirstSliceError::Identity)?;
        site.provenance = provenance.id;
        site.id = rootlight_ir::derive_occurrence_record_id(&site)
            .map_err(|_| FirstSliceError::Identity)?;
        self.changed.insert(old.id);
        self.removed.occurrences.push(old.clone());
        self.removed
            .relations
            .extend(edges.iter().copied().chain(caller_calls).cloned());
        self.added.occurrences.push(site);
        if self.producers.insert(provenance.id) {
            self.added.provenance.push(provenance);
        }
        Ok(())
    }

    fn replace(
        &mut self,
        frame: &Frame<'_>,
        old: &OccurrenceRecord,
        binding: &Binding,
        local: Option<SymbolId>,
    ) -> Result<(), FirstSliceError> {
        if self.protected.contains(&old.id)
            || self.changed.contains(&old.id)
            || frame.physical(old.source.span()).as_ref() != Some(&old.source)
        {
            return Ok(());
        }
        let (target, predicate) = match old.role {
            OccurrenceRole::ImportUse if old.syntax_kind == DYNAMIC_IMPORT => {
                (binding.symbol, RelationPredicate::Imports)
            }
            OccurrenceRole::Reference => (binding.symbol, RelationPredicate::RefersTo),
            OccurrenceRole::Read => (binding.symbol, RelationPredicate::Reads),
            OccurrenceRole::Write => (binding.symbol, RelationPredicate::Writes),
            OccurrenceRole::CallSite => match binding.callable {
                Callable::Runtime(target) => (target, RelationPredicate::Calls),
                Callable::Signature => (binding.symbol, RelationPredicate::DispatchCandidate),
                Callable::RuntimeCandidate(target, _) => {
                    (target, RelationPredicate::DispatchCandidate)
                }
                Callable::Unknown => return Ok(()),
                Callable::Uncertain(rule) => {
                    let Some(entity) =
                        frame
                            .resolved(old, RelationPredicate::Calls)
                            .filter(|entity| {
                                entity.kind == EntityKind::Variable && entity.id == binding.symbol
                            })
                    else {
                        return Ok(());
                    };
                    let Some(witness) =
                        entity.evidence.source.as_ref().filter(|source| {
                            frame.physical(source.span()).as_ref() == Some(source)
                        })
                    else {
                        return Ok(());
                    };
                    return self.withdraw_unproved_call(
                        frame,
                        old,
                        UnprovedCall {
                            entity,
                            witness: witness.clone(),
                            rule,
                            writes: Vec::new(),
                            derivation: Some(binding.clone()),
                        },
                    );
                }
            },
            _ => return Ok(()),
        };
        let edges = frame.edges.get(&old.id).map(Vec::as_slice).unwrap_or(&[]);
        let owned_edge = |edge: &RelationRecord| {
            edge.evidence.source == old.evidence.source && !self.protected.contains(&edge.id)
        };
        let written_runtime = predicate == RelationPredicate::Calls
            && old.syntax_kind == "typescript.call.call"
            && binding.symbol != target
            && frame.entities.get(&binding.symbol).is_some_and(|entity| {
                matches!(entity.kind, EntityKind::Variable | EntityKind::Constant)
            })
            && frame.entities.get(&target).is_some_and(|entity| {
                matches!(
                    entity.kind,
                    EntityKind::Closure | EntityKind::Function | EntityKind::Method
                )
            })
            && (old.target
                == (OccurrenceTarget::Resolved {
                    symbol: binding.symbol,
                })
                || frame.unresolved_lexical_call(old, binding.symbol));
        let mut prior_call = false;
        match (&old.target, edges) {
            (OccurrenceTarget::Resolved { symbol }, [edge])
                if written_runtime
                    && edge.predicate == RelationPredicate::Calls
                    && edge.object == RelationEndpoint::Entity(*symbol)
                    && owned_edge(edge) => {}

            (OccurrenceTarget::Resolved { symbol }, [edge])
                if predicate == RelationPredicate::DispatchCandidate
                    && *symbol == target
                    && edge.predicate == RelationPredicate::Calls
                    && edge.object == RelationEndpoint::Entity(target)
                    && owned_edge(edge) => {}
            (OccurrenceTarget::Unresolved { .. }, [])
                if matches!(binding.callable, Callable::RuntimeCandidate(_, _))
                    && predicate == RelationPredicate::DispatchCandidate => {}
            (OccurrenceTarget::Resolved { symbol }, [edge])
                if matches!(binding.callable, Callable::RuntimeCandidate(_, _))
                    && Some(*symbol) == local
                    && edge.predicate == RelationPredicate::Calls
                    && edge.provenance == old.provenance
                    && edge.object == RelationEndpoint::Entity(*symbol)
                    && owned_edge(edge) => {}
            _ if predicate == RelationPredicate::DispatchCandidate => return Ok(()),
            (OccurrenceTarget::Unresolved { .. }, []) => {}
            (OccurrenceTarget::Candidates { .. }, [])
                if old.role == OccurrenceRole::Reference && local.is_some() => {}
            (OccurrenceTarget::Resolved { symbol }, edges)
                if Some(*symbol) == local
                    && *symbol != target
                    && old.role == OccurrenceRole::Reference
                    && self.owns_local_reference_edges(
                        edges,
                        old.evidence.source.as_ref(),
                        *symbol,
                        &binding.overloads,
                    ) => {}
            (OccurrenceTarget::Unresolved { .. } | OccurrenceTarget::Candidates { .. }, edges)
                if predicate == RelationPredicate::Calls
                    && edges.iter().all(|edge| {
                        if !owned_edge(edge) {
                            return false;
                        }
                        match edge.predicate {
                            RelationPredicate::Calls
                                if !prior_call
                                    && (edge.object == RelationEndpoint::Entity(target)
                                        || written_runtime
                                            && edge.object
                                                == RelationEndpoint::Entity(binding.symbol)) =>
                            {
                                prior_call = true;
                                true
                            }
                            RelationPredicate::DispatchCandidate => {
                                matches!(old.target, OccurrenceTarget::Candidates { .. })
                                    && matches!(edge.object, RelationEndpoint::Entity(_))
                            }
                            _ => false,
                        }
                    }) => {}
            _ => return Ok(()),
        }
        let caller_calls = if written_runtime || predicate == RelationPredicate::DispatchCandidate {
            let previous_target = if let (Callable::RuntimeCandidate(_, _), Some(prior)) =
                (binding.callable, local)
            {
                prior
            } else if written_runtime {
                binding.symbol
            } else {
                target
            };
            frame
                .caller_calls
                .get(&old.source.span())
                .into_iter()
                .flatten()
                .copied()
                .filter(|edge| {
                    old.enclosing.map(RelationEndpoint::Entity) == Some(edge.subject)
                        && edge.object == RelationEndpoint::Entity(previous_target)
                        && edge.provenance == old.provenance
                        && edge.evidence.source == old.evidence.source
                })
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        };
        if caller_calls
            .iter()
            .any(|edge| self.protected.contains(&edge.id))
        {
            return Ok(());
        }
        let proved_owner = binding
            .call_owner
            .as_ref()
            .filter(|_| predicate == RelationPredicate::Calls);
        let mut evidence = binding.sources.clone();
        if let Some((_, source)) = proved_owner {
            evidence.insert(source.clone());
        }
        evidence.insert(old.source.clone());
        evidence.extend(old.evidence.source.iter().cloned());
        let mut parents = binding.parents.clone();
        parents.extend(local.map(FactRef::Entity));
        parents.insert(FactRef::Entity(target));
        parents.extend(proved_owner.map(|(owner, _)| FactRef::Entity(*owner)));
        let dispatch_rule = match (old.role, binding.callable) {
            (OccurrenceRole::CallSite, Callable::RuntimeCandidate(_, rule)) => Some(rule),
            _ => None,
        };
        let rule = dispatch_rule.unwrap_or(if predicate == RelationPredicate::Imports {
            DYNAMIC_RULE
        } else {
            RULE
        });
        let provenance = value_provenance(frame, old, rule, evidence, parents)?;
        let mut site = old.clone();
        site.target = if predicate == RelationPredicate::DispatchCandidate {
            OccurrenceTarget::Candidates {
                symbols: vec![target],
                total_count: 1,
                completeness: if dispatch_rule.is_some() {
                    CoverageStatus::Unknown
                } else {
                    CoverageStatus::Complete
                },
            }
        } else {
            OccurrenceTarget::Resolved { symbol: target }
        };
        site.provenance = provenance.id;
        if let Some((owner, _)) = proved_owner {
            site.enclosing = Some(*owner);
        }
        if dispatch_rule.is_some() {
            site.confidence =
                rootlight_ir::Confidence::new(650).map_err(|_| FirstSliceError::Identity)?;
        } else if predicate == RelationPredicate::Imports {
            site.confidence =
                rootlight_ir::Confidence::new(950).map_err(|_| FirstSliceError::Identity)?;
        }
        site.id = rootlight_ir::derive_occurrence_record_id(&site)
            .map_err(|_| FirstSliceError::Identity)?;
        let mut relation_evidence = site.evidence.clone();
        relation_evidence
            .derivation
            .extend([FactRef::Fact(site.id), FactRef::Entity(target)]);
        relation_evidence.derivation.sort_unstable();
        relation_evidence.derivation.dedup();
        let mut relation = RelationRecord {
            id: FactId::from_bytes([0; 20]),
            repository: site.repository,
            generation: site.generation,
            subject: if predicate == RelationPredicate::Imports {
                RelationEndpoint::File(site.file)
            } else {
                RelationEndpoint::Occurrence(site.id)
            },
            predicate,
            object: RelationEndpoint::Entity(target),
            confidence: site.confidence,
            evidence_kind: EvidenceKind::Derived,
            provenance: provenance.id,
            evidence: relation_evidence,
        };
        relation.id =
            derive_relation_record_id(&relation).map_err(|_| FirstSliceError::Identity)?;
        let add_caller = written_runtime && !caller_calls.is_empty()
            || proved_owner.is_some_and(|(owner, _)| {
                !frame
                    .caller_calls
                    .get(&site.source.span())
                    .into_iter()
                    .flatten()
                    .any(|edge| {
                        edge.subject == RelationEndpoint::Entity(*owner)
                            && edge.object == RelationEndpoint::Entity(target)
                            && edge.evidence.source == old.evidence.source
                    })
            });
        if add_caller && let Some(owner) = site.enclosing {
            self.added
                .relations
                .push(crate::ecmascript_argument_calls::caller_edge(
                    &relation, site.id, owner,
                )?);
        }
        self.added.relations.push(relation);
        self.changed.insert(old.id);
        self.removed.occurrences.push(old.clone());
        self.removed
            .relations
            .extend(edges.iter().copied().chain(caller_calls).cloned());
        self.added.occurrences.push(site);
        if self.producers.insert(provenance.id) {
            self.added.provenance.push(provenance);
        }
        Ok(())
    }
}

fn unresolved_dynamic_import(site: &OccurrenceRecord) -> bool {
    site.role == OccurrenceRole::ImportUse
        && site.syntax_kind == DYNAMIC_IMPORT
        && site.confidence.get() == 0
        && matches!(site.target, OccurrenceTarget::Unresolved { text_hash } if text_hash == site.syntactic_text_hash)
        && site.evidence.source.as_ref() == Some(&site.source)
        && site.evidence.derivation.is_empty()
}

pub(super) fn bind(
    document: &mut NormalizedIrDocument,
    routes: &TypeScriptProjectRoutes<'_>,
    sources: &[RustSourceInput],
    configuration: ContentHash,
    limits: &IrLimits,
    cancellation: &Cancellation,
    admit_workspace: &mut impl FnMut(u64) -> Result<(), FirstSliceError>,
) -> Result<(), FirstSliceError> {
    let recover_dynamic = document.occurrences.iter().any(unresolved_dynamic_import);
    if routes.is_empty() && !recover_dynamic {
        return Ok(());
    }
    let workspace =
        generation_neutral_workspace_bytes(document, || cancellation.check().is_ok())
            .map_err(|_| current_cancellation(cancellation).unwrap_or(FirstSliceError::Limits))?;
    let scratch = document
        .occurrences
        .len()
        .checked_mul(512)
        .and_then(|count| count.checked_add(document.entities.len().checked_mul(128)?))
        .ok_or(FirstSliceError::Limits)?;
    admit_workspace(
        workspace
            .checked_add(u64::try_from(scratch).map_err(|_| FirstSliceError::Limits)?)
            .ok_or(FirstSliceError::Limits)?,
    )?;
    let manifest = project_context_manifest("typescript", configuration, sources)?;
    let mut resolver = Resolver {
        frame: Frame::new(document, sources, cancellation)?,
        routes,
        syntax: BTreeMap::new(),
        defaults: BTreeMap::new(),
        factory_returns: BTreeMap::new(),
        returned_objects: returned_object_calls::ReturnedObjects::default(),
        assigned_callables: BTreeMap::new(),
        module_targets: BTreeMap::new(),
        resolution: ProjectModuleResolution::from_manifest(
            &manifest,
            SemanticProjectLanguage::TypeScript,
        ),
        work: MAX_RESOLUTION_WORK_LIMIT,
        cancellation,
    };
    let empty = || {
        let mut records = NormalizedIrDocument::empty(document.repository, document.generation);
        records.version = document.version;
        records
    };
    let mut changes = Changes {
        removed: empty(),
        added: empty(),
        protected: referenced_facts(document, cancellation)?,
        changed: BTreeSet::new(),
        producers: BTreeSet::new(),
    };
    let project_producers = if recover_dynamic || !routes.is_empty() {
        document
            .provenance
            .iter()
            .filter(|row| {
                row.language == "typescript"
                    && row.producer_kind == ProducerKind::Derivation
                    && row.tier == AnalysisTier::TierB
                    && row.frontend_version.as_deref() == Some("rootlight-project-structural-v1")
                    && row.rule.as_deref() == Some("rootlight.project-structural.v1")
                    && row.derivation_parents.is_empty()
            })
            .filter_map(|row| {
                let [input] = row.input_sources.as_slice() else {
                    return None;
                };
                let host = resolver.frame.modules.get(&input.span().file())?;
                (input == host.source
                    && row.evidence_sources.as_slice() == std::slice::from_ref(input))
                .then_some((row.id, input.span().file()))
            })
            .collect::<BTreeMap<_, _>>()
    } else {
        BTreeMap::new()
    };
    let test_setup = vitest_setup_bindings::Setup::collect(&mut resolver, document)?;
    let mut class_fields = class_fields::Fields::new(&resolver.frame, cancellation)?;
    let mut resolved_gaps = BTreeSet::new();
    let mut lexical_only_calls = Vec::new();
    for site in &document.occurrences {
        check_cancellation(cancellation)?;
        test_setup.apply(
            &resolver.frame,
            &mut changes,
            site,
            project_producers.get(&site.provenance) == Some(&site.file),
        )?;
        if unresolved_dynamic_import(site)
            && project_producers.get(&site.provenance) == Some(&site.file)
            && resolver
                .frame
                .site(site.source.span(), OccurrenceRole::ImportUse)
                == Some(site)
            && let Some(binding) = resolver.dynamic_module(site, limits.max_string_bytes)?
        {
            changes.replace(&resolver.frame, site, &binding, None)?;
            if changes.changed.contains(&site.id) {
                resolved_gaps.insert((
                    "ecmascript-dynamic-import-target-unavailable",
                    site.source.clone(),
                    site.provenance,
                ));
            }
        }
        if site.role == OccurrenceRole::CallSite
            && site.syntax_kind == "typescript.call.call"
            && project_producers.get(&site.provenance) == Some(&site.file)
            && resolver
                .frame
                .site(site.source.span(), OccurrenceRole::CallSite)
                == Some(site)
            && let Some(proof) = resolver.unproved_callable_source(site)?
            && project_producers.get(&proof.entity.provenance) == Some(&proof.witness.span().file())
        {
            changes.withdraw_unproved_call(&resolver.frame, site, proof)?;
        }
        if site.role == OccurrenceRole::CallSite
            && site.syntax_kind == "typescript.call.call"
            && project_producers.get(&site.provenance) == Some(&site.file)
            && resolver
                .frame
                .site(site.source.span(), OccurrenceRole::CallSite)
                == Some(site)
            && let Some(binding) = resolver.local_written_callable(site)?
        {
            if matches!(binding.callable, Callable::Unknown) {
                lexical_only_calls.push((site, binding));
            } else {
                changes.replace(&resolver.frame, site, &binding, None)?;
            }
        }
        if site.role == OccurrenceRole::CallSite
            && site.syntax_kind == "typescript.unproved_invocation.call"
            && matches!(site.target, OccurrenceTarget::Unresolved { .. })
            && resolver
                .frame
                .site(site.source.span(), OccurrenceRole::CallSite)
                == Some(site)
            && let Some((binding, owner)) = resolver.queued_callable(site)?
        {
            changes.replace(&resolver.frame, site, &binding, None)?;
            if changes.changed.contains(&site.id) {
                let mut edge = changes
                    .added
                    .relations
                    .last()
                    .cloned()
                    .ok_or(FirstSliceError::Identity)?;
                if edge.predicate != RelationPredicate::Calls
                    || edge.object != RelationEndpoint::Entity(binding.symbol)
                {
                    return Err(FirstSliceError::Identity);
                }
                edge.subject = RelationEndpoint::Entity(owner);
                edge.evidence.derivation.push(FactRef::Entity(owner));
                edge.evidence.derivation.sort_unstable();
                edge.evidence.derivation.dedup();
                edge.id =
                    derive_relation_record_id(&edge).map_err(|_| FirstSliceError::Identity)?;
                changes.added.relations.push(edge);
                resolved_gaps.insert((
                    "ecmascript-invocation-binding-and-dispatch-unavailable",
                    site.source.clone(),
                    site.provenance,
                ));
            }
        }
        if site.role == OccurrenceRole::CallSite
            && site.syntax_kind == "typescript.unproved_invocation.call"
            && matches!(site.target, OccurrenceTarget::Unresolved { .. })
            && !changes.changed.contains(&site.id)
            && resolver
                .frame
                .site(site.source.span(), OccurrenceRole::CallSite)
                == Some(site)
            && let Some(binding) = match resolver
                .frame
                .text(site.source.span())
                .and_then(|text| text.as_bytes().last())
            {
                Some(b'!') => resolver.captured_callback(site)?,
                Some(b']') => resolver.indexed_accessor(site)?,
                _ => None,
            }
        {
            changes.replace(&resolver.frame, site, &binding, None)?;
        }
        if site.role != OccurrenceRole::Reference || !routes.contains_key(&site.file) {
            continue;
        }
        let span = site.source.span();
        if resolver.frame.site(span, site.role) != Some(site) {
            continue;
        }
        if site.syntax_kind == "typescript.identifier.reference" {
            let Some(read) = resolver.frame.site(span, OccurrenceRole::Read) else {
                continue;
            };
            let Some(local) = resolver
                .frame
                .resolved(read, RelationPredicate::Reads)
                .filter(|entity| entity.kind == EntityKind::Import)
            else {
                continue;
            };
            let Some(import) = resolver.import_binding(local)? else {
                continue;
            };
            let Some(mut binding) = resolver.imported_value(import, &mut BTreeSet::new())? else {
                continue;
            };
            binding.observe(read);
            binding
                .sources
                .extend(resolver.frame.physical(import.statement()));
            changes.replace(&resolver.frame, site, &binding, Some(local.id))?;
            if let Some(call) = resolver
                .frame
                .site(span, OccurrenceRole::CallSite)
                .filter(|call| call.syntax_kind == "typescript.call.call")
            {
                resolver.bind_call_owner(call, &mut binding)?;
                if matches!(binding.callable, Callable::Unknown) {
                    if resolver
                        .frame
                        .resolved(call, RelationPredicate::Calls)
                        .is_some_and(|entity| {
                            entity.kind == EntityKind::Variable && entity.id == binding.symbol
                        })
                    {
                        lexical_only_calls.push((call, binding));
                    }
                } else {
                    changes.replace(&resolver.frame, call, &binding, Some(local.id))?;
                }
            }
        } else if site.syntax_kind == "typescript.member_name.reference"
            && matches!(site.target, OccurrenceTarget::Unresolved { .. })
            && let Some(binding) = resolver.member_value(span)?
        {
            changes.replace(&resolver.frame, site, &binding, None)?;
            if let Some(read) = resolver
                .frame
                .site(span, OccurrenceRole::Read)
                .filter(|read| {
                    read.syntax_kind == "typescript.value_load_member.reference"
                        || (read.syntax_kind.starts_with("typescript.unproved_member_")
                            && read.syntax_kind.ends_with("_read.reference"))
                })
            {
                changes.replace(&resolver.frame, read, &binding, None)?;
            }
            if matches!(
                resolver.frame.entities[&binding.symbol].kind,
                EntityKind::Field | EntityKind::Method
            ) && let Some(write) = resolver.frame.site(span, OccurrenceRole::Write)
                && write.syntax_kind.starts_with("typescript.unproved_member_")
                && write.syntax_kind.ends_with("_write.reference")
            {
                changes.replace(&resolver.frame, write, &binding, None)?;
            }
        } else {
            class_fields.bind(
                &mut resolver,
                &mut changes,
                site,
                &project_producers,
                limits,
            )?;
        }
    }
    // Give source-specific dispatch and uncertainty proofs precedence over lexical fallback.
    for (site, mut binding) in lexical_only_calls {
        check_cancellation(cancellation)?;
        binding.callable = Callable::Uncertain(VARIABLE_CALL_RULE);
        changes.replace(&resolver.frame, site, &binding, None)?;
    }
    if changes.removed.occurrences.is_empty() {
        return Ok(());
    }
    if !resolved_gaps.is_empty() {
        for gap in &document.skipped_regions {
            check_cancellation(cancellation)?;
            if gap.domain == IrFactDomain::Relations
                && gap.reason == SkippedRegionReason::UnsupportedConstruct
                && gap.evidence.source.as_ref() == Some(&gap.source)
                && gap.evidence.derivation.is_empty()
                && resolved_gaps.contains(&(
                    gap.detail.as_str(),
                    gap.source.clone(),
                    gap.provenance,
                ))
            {
                changes.removed.skipped_regions.push(gap.clone());
            }
        }
    }
    drop(resolver);
    supplemental_module_occurrences::RepairPlan::compiler_names(changes.removed, changes.added)
        .admit_generation(document, limits, cancellation)?
        .commit(cancellation)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rootlight_ir::{Confidence, EntityVisibility, FactEvidence};

    #[test]
    fn unresolved_factory_calls_only_reuse_their_exact_lexical_edge() {
        let repository = RepositoryId::from_bytes([1; 16]);
        let generation = GenerationId::from_bytes([2; 20]);
        let file = FileId::from_bytes([3; 20]);
        let site_id = FactId::from_bytes([4; 20]);
        let provenance = FactId::from_bytes([5; 20]);
        let symbol = SymbolId::from_bytes([6; 20]);
        let text_hash = content_hash(b"factory");
        let source = SourceRef::new(
            repository,
            generation,
            SourceSpan::new(file, 0, 7).unwrap(),
            text_hash,
            None,
        );
        let evidence = FactEvidence {
            source: Some(source.clone()),
            derivation: Vec::new(),
        };
        let entity = EntityRecord {
            id: symbol,
            repository,
            generation,
            kind: EntityKind::Variable,
            language: "typescript".into(),
            tier: AnalysisTier::TierB,
            canonical_name: "factory".into(),
            display_name: "factory".into(),
            qualified_name: "factory".into(),
            container: Some(ContainerRef::File(file)),
            visibility: EntityVisibility::Private,
            flags: Vec::new(),
            provenance,
            evidence: evidence.clone(),
        };
        let call = OccurrenceRecord {
            id: site_id,
            repository,
            generation,
            file,
            source,
            role: OccurrenceRole::CallSite,
            enclosing: None,
            target: OccurrenceTarget::Unresolved { text_hash },
            syntactic_text_hash: text_hash,
            syntax_kind: "typescript.call.call".into(),
            provenance,
            confidence: Confidence::new(0).unwrap(),
            evidence: evidence.clone(),
        };
        let edge = RelationRecord {
            id: FactId::from_bytes([7; 20]),
            repository,
            generation,
            subject: RelationEndpoint::Occurrence(site_id),
            predicate: RelationPredicate::Calls,
            object: RelationEndpoint::Entity(symbol),
            confidence: Confidence::new(800).unwrap(),
            evidence_kind: EvidenceKind::Derived,
            provenance,
            evidence,
        };
        let mut frame = Frame {
            modules: BTreeMap::new(),
            entities: BTreeMap::from([(symbol, &entity)]),
            sites: BTreeMap::new(),
            edges: BTreeMap::from([(site_id, vec![&edge])]),
            caller_calls: BTreeMap::new(),
            file_imports: BTreeSet::new(),
            default_values: BTreeMap::new(),
            written_callables: BTreeMap::new(),
            enum_members: BTreeMap::new(),
        };
        assert!(frame.unresolved_lexical_call(&call, symbol));
        let other_provenance = RelationRecord {
            provenance: FactId::from_bytes([8; 20]),
            ..edge.clone()
        };
        let unrelated = RelationRecord {
            object: RelationEndpoint::Entity(SymbolId::from_bytes([9; 20])),
            ..edge.clone()
        };
        for edges in [
            vec![&edge, &unrelated],
            vec![&other_provenance],
            vec![&unrelated],
        ] {
            frame.edges.insert(site_id, edges);
            assert!(!frame.unresolved_lexical_call(&call, symbol));
        }
    }

    #[test]
    fn typescript_runtime_values_recover_only_exact_overload_reference_edges() {
        let repository = RepositoryId::from_bytes([1; 16]);
        let generation = GenerationId::from_bytes([2; 20]);
        let file = FileId::from_bytes([3; 20]);
        let source = SourceRef::new(
            repository,
            generation,
            SourceSpan::new(file, 0, 4).unwrap(),
            content_hash(b"call"),
            None,
        );
        let local = SymbolId::from_bytes([4; 20]);
        let signature = SymbolId::from_bytes([5; 20]);
        let implementation = SymbolId::from_bytes([6; 20]);
        let unrelated = SymbolId::from_bytes([7; 20]);
        let overloads = BTreeSet::from([signature, implementation]);
        let edge = |target, id| RelationRecord {
            id: FactId::from_bytes([id; 20]),
            repository,
            generation,
            subject: RelationEndpoint::Occurrence(FactId::from_bytes([8; 20])),
            predicate: RelationPredicate::RefersTo,
            object: RelationEndpoint::Entity(target),
            confidence: Confidence::new(900).unwrap(),
            evidence_kind: EvidenceKind::Derived,
            provenance: FactId::from_bytes([9; 20]),
            evidence: FactEvidence {
                source: Some(source.clone()),
                derivation: Vec::new(),
            },
        };
        let local_edge = edge(local, 10);
        let signature_edge = edge(signature, 11);
        let implementation_edge = edge(implementation, 12);
        let unrelated_edge = edge(unrelated, 13);
        let complete = [&local_edge, &signature_edge, &implementation_edge];
        let mut changes = Changes {
            removed: NormalizedIrDocument::empty(repository, generation),
            added: NormalizedIrDocument::empty(repository, generation),
            protected: BTreeSet::new(),
            changed: BTreeSet::new(),
            producers: BTreeSet::new(),
        };
        assert!(changes.owns_local_reference_edges(
            &[&local_edge],
            Some(&source),
            local,
            &overloads
        ));
        assert!(changes.owns_local_reference_edges(&complete, Some(&source), local, &overloads));
        assert!(!changes.owns_local_reference_edges(
            &[&local_edge, &signature_edge],
            Some(&source),
            local,
            &overloads,
        ));
        assert!(!changes.owns_local_reference_edges(
            &[
                &local_edge,
                &signature_edge,
                &implementation_edge,
                &unrelated_edge
            ],
            Some(&source),
            local,
            &overloads,
        ));
        changes.protected.insert(signature_edge.id);
        assert!(!changes.owns_local_reference_edges(&complete, Some(&source), local, &overloads));
    }
}
