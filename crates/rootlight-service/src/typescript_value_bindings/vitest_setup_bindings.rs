//! Joins an authored test setup installation to a configured ambient call.

use super::*;

pub(super) const RULE: &str = "typescript.vitest-setup-call-candidate/1";
const AMBIENT_READ: &str = "typescript.compiler-project-ambient-call-read/1";
const AMBIENT_REFERENCE: &str = "typescript.compiler-project-ambient-call-reference/1";
const PROPERTY_REFERENCE: &str = "typescript-compiler-property-v1.host-selected-programs";

#[derive(Default)]
pub(super) struct Setup<'a> {
    bindings: BTreeMap<&'a str, Installation>,
    ambient: BTreeMap<FactId, &'a str>,
}

struct Installation {
    declaration: Option<SymbolId>,
    binding: Binding,
}

impl<'a> Setup<'a> {
    pub(super) fn collect(
        resolver: &mut Resolver<'a, '_>,
        document: &'a NormalizedIrDocument,
    ) -> Result<Self, FirstSliceError> {
        let mut setup = Self::default();
        for row in &document.provenance {
            check_cancellation(resolver.cancellation)?;
            if row.language == "typescript"
                && row.producer_kind == ProducerKind::Rule
                && row.tier == AnalysisTier::TierB
                && let Some(rule @ (AMBIENT_READ | AMBIENT_REFERENCE | PROPERTY_REFERENCE)) =
                    row.rule.as_deref()
            {
                setup.ambient.insert(row.id, rule);
            }
        }
        if !setup.ambient.is_empty() {
            setup.bindings = resolver.vitest_installations(&setup.ambient)?;
        }
        Ok(setup)
    }

    pub(super) fn apply(
        &self,
        frame: &Frame<'_>,
        changes: &mut Changes,
        site: &OccurrenceRecord,
        structural: bool,
    ) -> Result<(), FirstSliceError> {
        let Some((declaration, read, reference)) = self.ambient_call(frame, site) else {
            return Ok(());
        };
        let Some(declaration_source) = declaration.evidence.source.as_ref() else {
            return Ok(());
        };
        let prior = match site.target {
            OccurrenceTarget::Unresolved { .. } => None,
            OccurrenceTarget::Resolved { .. } if structural => {
                let Some(prior) = hidden_local_target(frame, site) else {
                    return Ok(());
                };
                Some(prior)
            }
            _ => return Ok(()),
        };
        let installed = frame
            .modules
            .get(&site.file)
            .filter(|module| is_default_test_path(&module.file.path))
            .and_then(|_| self.bindings.get(declaration.canonical_name.as_str()))
            .filter(|installation| {
                installation
                    .declaration
                    .is_none_or(|id| id == declaration.id)
            })
            .map(|installation| &installation.binding);
        if installed.is_none() && prior.is_none() {
            return Ok(());
        }
        let mut binding = installed
            .cloned()
            .unwrap_or_else(|| Binding::new(declaration, declaration_source.clone()));
        binding.observe(read);
        binding.observe(reference);
        binding.sources.insert(declaration_source.clone());
        binding.parents.insert(FactRef::Entity(declaration.id));
        if let Some((entity, scope)) = prior {
            let Some(scope_source) = &scope.evidence.source else {
                return Ok(());
            };
            binding.sources.insert(scope_source.clone());
            binding.parents.insert(FactRef::Entity(scope.id));
            if installed.is_none() {
                return changes.withdraw_unproved_call(
                    frame,
                    site,
                    UnprovedCall {
                        entity,
                        witness: scope_source.clone(),
                        rule: "typescript.configured-ambient-dispatch-unavailable/1",
                        writes: Vec::new(),
                        derivation: Some(binding),
                    },
                );
            }
        }
        changes.replace(frame, site, &binding, prior.map(|(entity, _)| entity.id))
    }

    fn ambient_call<'frame>(
        &self,
        frame: &Frame<'frame>,
        site: &OccurrenceRecord,
    ) -> Option<(
        &'frame EntityRecord,
        &'frame OccurrenceRecord,
        &'frame OccurrenceRecord,
    )> {
        if self.ambient.is_empty()
            || site.role != OccurrenceRole::CallSite
            || site.syntax_kind != "typescript.call.call"
            || frame.site(site.source.span(), OccurrenceRole::CallSite) != Some(site)
        {
            return None;
        }
        let span = site.source.span();
        let read = frame.site(span, OccurrenceRole::Read)?;
        let reference = frame.site(span, OccurrenceRole::Reference)?;
        let declaration = frame.resolved(read, RelationPredicate::Reads)?;
        (self.ambient.get(&read.provenance) == Some(&AMBIENT_READ)
            && self.ambient.get(&reference.provenance) == Some(&AMBIENT_REFERENCE)
            && frame.resolved(reference, RelationPredicate::RefersTo)?.id == declaration.id
            && declaration.canonical_name == frame.text(span)?
            && read.source == site.source
            && reference.source == site.source)
            .then_some((declaration, read, reference))
    }
}

fn hidden_local_target<'a>(
    frame: &Frame<'a>,
    site: &OccurrenceRecord,
) -> Option<(&'a EntityRecord, &'a EntityRecord)> {
    let target = frame.resolved(site, RelationPredicate::Calls)?;
    let ContainerRef::Entity(owner) = target.container? else {
        return None;
    };
    let scope = frame.entities.get(&owner).copied()?;
    let extent = scope.evidence.source.as_ref()?;
    let use_span = site.source.span();
    let owner_span = extent.span();
    (target.provenance == site.provenance
        && scope.provenance == site.provenance
        && matches!(
            scope.kind,
            EntityKind::Closure | EntityKind::Function | EntityKind::Method
        )
        && scope.language == "typescript"
        && owner_span.file() == site.file
        && frame.physical(owner_span).as_ref() == Some(extent)
        && (owner_span.end_byte() <= use_span.start_byte()
            || use_span.end_byte() <= owner_span.start_byte()))
    .then_some((target, scope))
}

fn is_default_test_path(path: &str) -> bool {
    [".test.ts", ".spec.ts", ".test.tsx", ".spec.tsx"]
        .iter()
        .any(|suffix| path.ends_with(suffix))
        && !path.split('/').any(|part| {
            matches!(
                part,
                "node_modules"
                    | "dist"
                    | "cypress"
                    | ".idea"
                    | ".git"
                    | ".cache"
                    | ".output"
                    | ".temp"
            )
        })
}

fn local_setup_path(quoted: &str) -> Option<&str> {
    let literal = quoted.strip_prefix(['\'', '"'])?;
    let path = literal.strip_suffix(quoted.chars().next()?)?;
    let path = path.strip_prefix("./").unwrap_or(path);
    (path.ends_with(".ts")
        && !path.ends_with(".d.ts")
        && path.split('/').all(|part| {
            !matches!(part, "" | "." | "..")
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        }))
    .then_some(path)
}

impl<'a> Resolver<'a, '_> {
    fn vitest_installations(
        &mut self,
        compiler_rules: &BTreeMap<FactId, &str>,
    ) -> Result<BTreeMap<&'a str, Installation>, FirstSliceError> {
        let mut configs = self.frame.modules.values().filter(|module| {
            (module.file.path.starts_with("vitest.config.")
                || module.file.path.starts_with("vitest.workspace."))
                && !module.file.path.contains('/')
        });
        let (Some(config), None) = (configs.next(), configs.next()) else {
            return Ok(BTreeMap::new());
        };
        let config_file = config.file.id;
        let config_bytes = config.snapshot.content();
        if config.file.path != "vitest.config.ts" {
            return Ok(BTreeMap::new());
        }
        self.syntax(config_file)?;
        let Some(syntax) = self.syntax.get(&config_file).and_then(Option::as_ref) else {
            return Ok(BTreeMap::new());
        };
        let Some(setup) = syntax
            .vitest_setup(config_bytes, &mut self.work, self.cancellation)
            .map_err(|_| {
                current_cancellation(self.cancellation).unwrap_or(FirstSliceError::Adapter)
            })?
        else {
            return Ok(BTreeMap::new());
        };
        let Some(mut config_proof) =
            self.external_named_import(setup.configure, "defineConfig", &["vitest/config"])?
        else {
            return Ok(BTreeMap::new());
        };
        if let Some(resolver) = setup.resolver {
            let Some(mut path_proof) = self.vitest_path_helper(resolver)? else {
                return Ok(BTreeMap::new());
            };
            config_proof.sources.append(&mut path_proof.sources);
            config_proof.parents.append(&mut path_proof.parents);
        }
        let Some(path) = self.frame.text(setup.path).and_then(local_setup_path) else {
            return Ok(BTreeMap::new());
        };
        let mut files = self
            .frame
            .modules
            .values()
            .filter(|module| module.file.path == path);
        let (Some(file), None) = (files.next(), files.next()) else {
            return Ok(BTreeMap::new());
        };
        let file_id = file.file.id;
        let bytes = file.snapshot.content();
        self.syntax(file_id)?;
        let Some(syntax) = self.syntax.get(&file_id).and_then(Option::as_ref) else {
            return Ok(BTreeMap::new());
        };
        let Some(writes) = syntax
            .global_installations(bytes, &mut self.work, self.cancellation)
            .map_err(|_| {
                current_cancellation(self.cancellation).unwrap_or(FirstSliceError::Adapter)
            })?
        else {
            return Ok(BTreeMap::new());
        };
        config_proof.sources.extend(self.frame.physical(setup.path));
        let mut bindings = BTreeMap::new();
        let mut seen = BTreeSet::new();
        let mut repeated = BTreeSet::new();
        for write in writes {
            check_cancellation(self.cancellation)?;
            let Some(name) = self.frame.text(write.name) else {
                continue;
            };
            if !seen.insert(name) {
                repeated.insert(name);
                continue;
            }
            let Some(receiver) = self
                .frame
                .site(write.receiver, OccurrenceRole::Read)
                .filter(|site| {
                    matches!(site.target, OccurrenceTarget::Unresolved { .. })
                        && self.frame.physical(write.receiver).as_ref() == Some(&site.source)
                })
            else {
                continue;
            };
            let Some(field) = self
                .frame
                .site(write.name, OccurrenceRole::Reference)
                .filter(|site| {
                    site.syntax_kind == "typescript.member_name.reference"
                        && self.frame.physical(write.name).as_ref() == Some(&site.source)
                })
            else {
                continue;
            };
            let declaration =
                if compiler_rules.get(&field.provenance) == Some(&PROPERTY_REFERENCE) {
                    let Some(declaration) =
                        self.frame
                            .resolved(field, RelationPredicate::RefersTo)
                            .filter(|entity| {
                                entity.canonical_name == name
                                    && entity.evidence.source.as_ref().is_some_and(|source| {
                                        self.frame.modules.get(&source.span().file()).is_some_and(
                                            |module| module.file.path.ends_with(".d.ts"),
                                        )
                                    })
                            })
                    else {
                        continue;
                    };
                    Some(declaration.id)
                } else if self.frame.text(write.receiver) == Some("globalThis")
                    && matches!(field.target, OccurrenceTarget::Unresolved { .. })
                {
                    // The built-in receiver has no authored declaration. The ambient
                    // callee proof supplies the declaration on the consumer side.
                    None
                } else {
                    continue;
                };
            let Some(read) = self.frame.site(write.value, OccurrenceRole::Read) else {
                continue;
            };
            let Some(import) = self.frame.resolved(read, RelationPredicate::Reads) else {
                continue;
            };
            let Some(TypeScriptValueImport::Named {
                statement,
                name: remote,
            }) = self.import_binding(import)?
            else {
                continue;
            };
            let Some((_, routes)) = self.routes.get(&file_id) else {
                continue;
            };
            if !routes.authored_exports().iter().any(|route| {
                route.import == Some(statement)
                    && (route.module.starts_with("./") || route.module.starts_with("../"))
            }) {
                continue;
            }
            let Some(mut binding) = self.named_value(remote)? else {
                continue;
            };
            let Callable::Runtime(target) = binding.callable else {
                continue;
            };
            binding.observe(receiver);
            binding.observe(field);
            binding.observe(read);
            binding
                .sources
                .extend(self.frame.physical(write.assignment));
            binding.sources.extend(self.frame.physical(write.name));
            binding.sources.extend(config_proof.sources.iter().cloned());
            binding.parents.insert(FactRef::Entity(import.id));
            binding.parents.extend(config_proof.parents.iter().copied());
            binding.callable = Callable::RuntimeCandidate(target, RULE);
            bindings.insert(
                name,
                Installation {
                    declaration,
                    binding,
                },
            );
        }
        bindings.retain(|name, _| !repeated.contains(name));
        Ok(bindings)
    }

    fn external_named_import(
        &mut self,
        callee: SourceSpan,
        exported: &str,
        modules: &[&str],
    ) -> Result<Option<Binding>, FirstSliceError> {
        let Some(read) = self.frame.site(callee, OccurrenceRole::Read) else {
            return Ok(None);
        };
        let Some(import) = self.frame.resolved(read, RelationPredicate::Reads) else {
            return Ok(None);
        };
        let Some(TypeScriptValueImport::Named { statement, name }) = self.import_binding(import)?
        else {
            return Ok(None);
        };
        let Some((_, routes)) = self.routes.get(&statement.file()) else {
            return Ok(None);
        };
        if self.frame.text(name) != Some(exported)
            || !routes
                .authored_exports()
                .iter()
                .any(|route| route.import == Some(statement) && modules.contains(&route.module))
        {
            return Ok(None);
        }
        let Some(source) = self.frame.physical(statement) else {
            return Ok(None);
        };
        let mut binding = Binding::new(import, source);
        binding.observe(read);
        Ok(Some(binding))
    }

    fn vitest_path_helper(
        &mut self,
        callee: SourceSpan,
    ) -> Result<Option<Binding>, FirstSliceError> {
        let Some(read) = self.frame.site(callee, OccurrenceRole::Read) else {
            return Ok(None);
        };
        let Some(helper) = self.frame.resolved(read, RelationPredicate::Reads) else {
            return Ok(None);
        };
        let Some(source) = helper.evidence.source.as_ref().filter(|source| {
            source.span().file() == callee.file()
                && self.frame.physical(source.span()).as_ref() == Some(source)
        }) else {
            return Ok(None);
        };
        self.syntax(callee.file())?;
        let Some((resolver, directory)) = self
            .syntax
            .get(&callee.file())
            .and_then(Option::as_ref)
            .and_then(|syntax| {
                syntax.vitest_path_resolver(
                    source.span(),
                    self.frame.modules[&callee.file()].snapshot.content(),
                )
            })
        else {
            return Ok(None);
        };
        let Some(directory) = self
            .frame
            .site(directory, OccurrenceRole::Read)
            .filter(|site| {
                matches!(site.target, OccurrenceTarget::Unresolved { .. })
                    && self.frame.physical(site.source.span()).as_ref() == Some(&site.source)
            })
        else {
            return Ok(None);
        };
        let Some(mut proof) =
            self.external_named_import(resolver, "resolve", &["path", "node:path"])?
        else {
            return Ok(None);
        };
        proof.observe(read);
        proof.observe(directory);
        proof.sources.insert(source.clone());
        proof.parents.insert(FactRef::Entity(helper.id));
        Ok(Some(proof))
    }
}
