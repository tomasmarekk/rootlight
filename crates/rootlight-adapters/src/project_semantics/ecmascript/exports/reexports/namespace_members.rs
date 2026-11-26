//! Demand-driven member lookup through ECMAScript module namespace objects.
//! Namespace identities refer to source-backed file modules; member paths reuse
//! the bounded export graph rather than flattening every transitive namespace.

use super::*;
use crate::project_semantics::ecmascript::references;

impl ProjectFactsBuilder<'_, '_, '_> {
    pub(super) fn materialize_namespace_members(
        &mut self,
        graph: &ExportGraph,
        modules: &BTreeMap<(FileId, String), Vec<FileId>>,
        remaining: &mut usize,
        gaps: &mut Vec<(SourceSpan, &'static str)>,
    ) -> Result<(), AdapterError> {
        self.budget.expand(
            self.entities.len(),
            self.request.limits(),
            self.cancellation,
        )?;
        let module_entities: BTreeMap<_, _> = self
            .entities
            .iter()
            .filter(|entity| self.module_by_file.get(&entity.file) == Some(&entity.symbol))
            .map(|entity| (entity.file, entity))
            .collect();
        let mut bindings_by_local = BTreeMap::<_, Vec<_>>::new();
        let mut member_cache = BTreeMap::new();
        let entities_by_symbol: BTreeMap<_, _> = self
            .entities
            .iter()
            .map(|entity| (entity.symbol, entity))
            .collect();
        let typescript = self.analyzer.language == SemanticProjectLanguage::TypeScript;
        let mut enum_members = BTreeMap::new();
        if typescript {
            for (index, declaration) in self.declarations.iter().enumerate() {
                check_periodically(index, self.cancellation)?;
                if declaration.kind != EntityKind::Constant || declaration.synthetic {
                    continue;
                }
                let Some(parent) = declaration.parent_declaration else {
                    continue;
                };
                let Some(owner) = self.symbol_by_declaration.get(&(declaration.file, parent))
                else {
                    continue;
                };
                if !entities_by_symbol
                    .get(owner)
                    .is_some_and(|entity| entity.kind == EntityKind::Enum)
                {
                    continue;
                }
                let Some(member) = self
                    .symbol_by_declaration
                    .get(&(declaration.file, declaration.local_id))
                    .and_then(|symbol| entities_by_symbol.get(symbol))
                else {
                    continue;
                };
                self.budget
                    .expand(1, self.request.limits(), self.cancellation)?;
                enum_members
                    .entry((*owner, declaration.name.as_str()))
                    .and_modify(|known| *known = None)
                    .or_insert(Some(*member));
            }
        }
        let enum_target = |owner, name: &str, type_only| {
            enum_members
                .get(&(owner, name))
                .copied()
                .flatten()
                .map(|member| ExportTarget {
                    entity: member.clone(),
                    type_only,
                    module_namespace: false,
                })
        };
        for import in &self.imports {
            for binding in &import.bindings {
                self.budget
                    .expand(1, self.request.limits(), self.cancellation)?;
                let (local, imported) = match binding {
                    ImportBinding::Named { local, imported } => (local.as_str(), Some(imported)),
                    ImportBinding::Namespace { local } => (local.as_str(), None),
                    _ => continue,
                };
                bindings_by_local
                    .entry((import.file, local))
                    .or_default()
                    .push((import, imported));
            }
        }
        for occurrence in &self.occurrences {
            self.cancellation.check()?;
            if !matches!(
                occurrence.role,
                OccurrenceRole::Reference | OccurrenceRole::CallSite | OccurrenceRole::TypeUse
            ) {
                continue;
            }
            if references::is_member_name(&occurrence.syntax_kind) && occurrence.qualifier.is_none()
            {
                continue;
            }
            let qualifier = occurrence.qualifier.as_deref().unwrap_or(&occurrence.name);
            let Some(root) = qualifier.split('.').next() else {
                continue;
            };
            let enum_access = typescript
                && occurrence.role == OccurrenceRole::Reference
                && occurrence.syntax_kind == "typescript.member_name.reference"
                && occurrence.qualifier.is_some();
            let local =
                self.ecmascript_bindings
                    .visible(occurrence, root, false, self.cancellation)?;
            if !local.is_empty() {
                self.budget
                    .expand(local.len(), self.request.limits(), self.cancellation)?;
                let targets = if occurrence.qualifier.is_none() {
                    local
                        .iter()
                        .filter_map(|binding| {
                            self.symbol_by_declaration
                                .get(&(occurrence.file, binding.declaration))
                        })
                        .filter_map(|symbol| entities_by_symbol.get(symbol))
                        .map(|entity| ExportTarget {
                            entity: (*entity).clone(),
                            type_only: false,
                            module_namespace: false,
                        })
                        .collect()
                } else if enum_access
                    && qualifier == root
                    && let [binding] = local.as_slice()
                    && let Some(owner) = self
                        .symbol_by_declaration
                        .get(&(occurrence.file, binding.declaration))
                    && let Some(member) = enum_target(*owner, &occurrence.name, false)
                {
                    self.typescript_enum_member_uses
                        .insert(occurrence.source.span());
                    vec![member]
                } else {
                    gaps.push((
                        occurrence.source.span(),
                        "ecmascript-local-member-resolution-unavailable",
                    ));
                    // A local receiver shadows module lookup, not method dispatch.
                    // Mark that route explicitly so a same-named import cannot rebind it.
                    if occurrence.role == OccurrenceRole::CallSite
                        && occurrence.qualifier.as_deref() == Some(root)
                    {
                        self.ecmascript_receiver_calls
                            .insert(occurrence.source.span());
                        continue;
                    }
                    Vec::new()
                };
                self.namespace_occurrence_targets
                    .insert(occurrence.source.span(), targets);
                continue;
            }
            let Some(bindings) = bindings_by_local.get(&(occurrence.file, root)) else {
                continue;
            };
            let direct_function_use = self.analyzer.language == SemanticProjectLanguage::TypeScript
                && matches!(
                    (occurrence.role, occurrence.syntax_kind.as_str()),
                    (OccurrenceRole::Reference, "typescript.identifier.reference")
                        | (OccurrenceRole::CallSite, "typescript.call.call")
                )
                && occurrence.qualifier.is_none()
                && bindings.len() == 1;
            let mut handled = false;
            let mut selected = BTreeMap::<SymbolId, ExportTarget>::new();
            let mut enum_read_target = None;
            for (import, imported) in bindings {
                self.cancellation.check()?;
                let mut targets = Vec::new();
                let files = modules
                    .get(&(import.file, import.module.clone()))
                    .map(Vec::as_slice)
                    .unwrap_or_default();
                for file in files {
                    if let Some(name) = imported {
                        // Import names have already been resolved once by the
                        // export graph. Repeated reads must not spend graph work again.
                        self.budget.expand(
                            self.exports
                                .get(file)
                                .and_then(|exports| exports.get(name.as_str()))
                                .map_or(0, Vec::len),
                            self.request.limits(),
                            self.cancellation,
                        )?;
                        targets.extend(
                            self.exports
                                .get(file)
                                .and_then(|exports| exports.get(name.as_str()))
                                .into_iter()
                                .flatten()
                                .cloned(),
                        );
                    } else if let Some(entity) = module_entities.get(file) {
                        self.budget
                            .expand(1, self.request.limits(), self.cancellation)?;
                        targets.push(ExportTarget {
                            entity: (*entity).clone(),
                            type_only: false,
                            module_namespace: true,
                        });
                    }
                }
                if direct_function_use
                    && imported.is_some()
                    && files.len() == 1
                    && !import.type_only.contains(root)
                    && !targets.is_empty()
                    && targets.iter().all(|target| {
                        target.entity.kind == EntityKind::Function
                            && !target.module_namespace
                            && !target.type_only
                    })
                {
                    // A visible import takes precedence over declarations in sibling scopes.
                    self.typescript_imported_function_uses.insert(
                        (occurrence.source.span(), occurrence.role),
                        targets
                            .into_iter()
                            .map(|target| target.entity.symbol)
                            .collect(),
                    );
                    continue;
                }
                let unique_enum_route = enum_access && bindings.len() == 1 && files.len() == 1;
                if !targets.is_empty()
                    && !targets.iter().any(|target| target.module_namespace)
                    && !(unique_enum_route
                        && matches!(targets.as_slice(), [target] if target.entity.kind == EntityKind::Enum))
                {
                    // Ordinary imported objects need their own property or
                    // dispatch analysis, not module-export lookup.
                    continue;
                }
                handled = true;
                for target in &mut targets {
                    target.type_only |= import.type_only.contains(root);
                }
                let mut names = qualifier
                    .split('.')
                    .skip(1)
                    .chain(
                        occurrence
                            .qualifier
                            .as_ref()
                            .map(|_| occurrence.name.as_str()),
                    )
                    .peekable();
                while let Some(name) = names.next() {
                    if unique_enum_route
                        && names.peek().is_none()
                        && let [owner] = targets.as_slice()
                        && let Some(member) =
                            enum_target(owner.entity.symbol, name, owner.type_only)
                    {
                        enum_read_target = Some(member.entity.symbol);
                        targets = vec![member];
                        break;
                    }
                    let mut members = BTreeMap::<SymbolId, ExportTarget>::new();
                    for target in targets.iter().filter(|target| target.module_namespace) {
                        *remaining =
                            (*remaining).min(self.budget.remaining_work(self.request.limits()));
                        let before = *remaining;
                        let result = graph.resolve_cached(
                            (target.entity.file, name.to_owned()),
                            &self.exports,
                            &mut member_cache,
                            remaining,
                            self.cancellation,
                        )?;
                        self.budget.expand(
                            before - *remaining,
                            self.request.limits(),
                            self.cancellation,
                        )?;
                        match result {
                            ExportResolution::Targets(found) => {
                                self.budget.expand(
                                    found.len(),
                                    self.request.limits(),
                                    self.cancellation,
                                )?;
                                for mut member in found.iter().cloned() {
                                    self.cancellation.check()?;
                                    member.type_only |= target.type_only;
                                    members
                                        .entry(member.entity.symbol)
                                        .and_modify(|known| known.type_only &= member.type_only)
                                        .or_insert(member);
                                }
                            }
                            ExportResolution::Unavailable(detail) => {
                                gaps.push((occurrence.source.span(), detail))
                            }
                        }
                    }
                    targets = members.into_values().collect();
                    if targets.is_empty() {
                        break;
                    }
                }
                for target in targets {
                    selected
                        .entry(target.entity.symbol)
                        .and_modify(|known| known.type_only &= target.type_only)
                        .or_insert(target);
                }
            }
            if handled {
                let type_position = references::is_type_position(occurrence);
                let mut typed_value = false;
                let mut called_namespace = false;
                selected.retain(|_, target| {
                    typed_value |= target.type_only && !type_position;
                    called_namespace |=
                        target.module_namespace && occurrence.role == OccurrenceRole::CallSite;
                    (!target.type_only || type_position)
                        && (!target.module_namespace || occurrence.role != OccurrenceRole::CallSite)
                });
                if typed_value {
                    gaps.push((occurrence.source.span(), "ecmascript-type-only-value-use"));
                }
                if called_namespace {
                    gaps.push((
                        occurrence.source.span(),
                        "ecmascript-namespace-not-callable",
                    ));
                }
                if selected.is_empty() {
                    gaps.push((
                        occurrence.source.span(),
                        "ecmascript-namespace-member-unavailable",
                    ));
                }
                if enum_read_target
                    .is_some_and(|symbol| selected.len() == 1 && selected.contains_key(&symbol))
                {
                    self.typescript_enum_member_uses
                        .insert(occurrence.source.span());
                }
                self.namespace_occurrence_targets
                    .insert(occurrence.source.span(), selected.into_values().collect());
            }
        }
        Ok(())
    }
}

impl ExportGraph {
    fn resolve_cached<'a>(
        &self,
        key: ExportKey,
        direct: &BTreeMap<FileId, BTreeMap<String, Vec<ExportTarget>>>,
        cache: &'a mut BTreeMap<ExportKey, ExportResolution>,
        remaining: &mut usize,
        cancellation: &Cancellation,
    ) -> Result<&'a ExportResolution, AdapterError> {
        cancellation.check()?;
        Ok(match cache.entry(key) {
            std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::btree_map::Entry::Vacant(entry) => {
                let resolved = self.resolve(entry.key(), direct, remaining, cancellation)?;
                entry.insert(resolved)
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeated_namespace_members_share_graph_work_and_preserve_cancellation() {
        let graph = ExportGraph::default();
        let file = FileId::from_bytes([1; 20]);
        let key = (file, "Public".to_owned());
        let direct = BTreeMap::new();
        let mut cache = BTreeMap::new();
        let mut remaining = 1;
        let cancellation = Cancellation::new();
        for _ in 0..3 {
            assert!(
                matches!(graph.resolve_cached(key.clone(), &direct, &mut cache, &mut remaining, &cancellation).unwrap(), ExportResolution::Targets(targets) if targets.is_empty())
            );
            assert_eq!(remaining, 0);
        }
        let missing = (file, "Other".to_owned());
        assert!(matches!(
            graph
                .resolve_cached(missing, &direct, &mut cache, &mut remaining, &cancellation)
                .unwrap(),
            ExportResolution::Unavailable("ecmascript-reexport-work-limit")
        ));
        assert_eq!(cache.len(), 2);
        cancellation.cancel(rootlight_cancel::CancellationReason::ClientRequest);
        assert!(matches!(
            graph.resolve_cached(key, &direct, &mut cache, &mut remaining, &cancellation),
            Err(AdapterError::Cancelled {
                reason: rootlight_cancel::CancellationReason::ClientRequest
            })
        ));
    }
}
