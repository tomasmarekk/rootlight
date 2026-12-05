//! Joins a subclass factory to the constructor through the selected Program's native imports.

use super::*;
use rootlight_adapters::typescript_program::{
    TypeScriptProgramDefaultFunctionSite, TypeScriptProgramDirectImportedFunctionCall,
};

struct InstallationEvidence {
    inputs: Vec<SourceRef>,
    evidence: Vec<SourceRef>,
}

pub(in crate::typescript_programs::import_fields) fn boundaries<'a>(
    result: &'a TypeScriptProgramResult,
    review: &ReviewedVueCompilerExecution,
    required: &mut BTreeMap<&'a str, BTreeSet<usize>>,
    cancellation: &Cancellation,
) -> Result<(), FirstSliceError> {
    let [entry, runtime, _] = review.endpoints();
    let mut add = |path: &'a str, range: TypeScriptProgramRange| -> Result<(), FirstSliceError> {
        let path = path
            .strip_prefix(PROJECT)
            .ok_or(FirstSliceError::Identity)?;
        required
            .entry(path)
            .or_default()
            .extend([range.start, range.end]);
        Ok(())
    };
    for program in &result.programs {
        check_cancellation(cancellation)?;
        let Some(section) = &program.default_function_constructions else {
            continue;
        };
        let Some(calls) = &program.direct_imported_function_calls else {
            continue;
        };
        let paths = section
            .routes
            .iter()
            .filter(|route| {
                matches!(route.hops.as_slice(), [first, second, ..]
                if first.path == entry.virtual_path && second.path == runtime.virtual_path)
            })
            .flat_map(|route| &route.hops)
            .filter(|hop| hop.import.is_some())
            .map(|hop| hop.path.as_str())
            .collect::<BTreeSet<_>>();
        for row in calls
            .iter()
            .filter(|row| paths.contains(row.source.as_str()))
        {
            check_cancellation(cancellation)?;
            add(&row.source, row.call)?;
            add(&row.target.path, row.target.declaration)?;
            for nested in calls.iter().filter(|nested| {
                nested.source == row.target.path
                    && row.target.body.start < nested.call.start
                    && nested.call.end < row.target.body.end
            }) {
                check_cancellation(cancellation)?;
                add(&nested.source, nested.call)?;
                add(&nested.target.path, nested.target.declaration)?;
            }
        }
        for row in &section.sites {
            check_cancellation(cancellation)?;
            let Some(route) = section.routes.get(row.route) else {
                continue;
            };
            if matches!(route.hops.as_slice(), [first, second, ..]
                if first.path == entry.virtual_path && second.path == runtime.virtual_path)
            {
                add(&row.source, row.import.local)?;
            }
        }
    }
    Ok(())
}

#[derive(Clone, PartialEq, Eq)]
pub(super) struct ExtensionFactory {
    pub(super) import: SourceRef,
    pub(super) inputs: Vec<SourceRef>,
    pub(super) evidence: Vec<SourceRef>,
}

pub(super) struct Roots<'a, 'source> {
    pub(super) sources: &'a BTreeMap<&'a str, Source<'source>>,
    pub(super) routes: &'a TypeScriptProjectRoutes<'source>,
    pub(super) result: &'a TypeScriptProgramResult,
    pub(super) cancellation: &'a Cancellation,
}

impl Roots<'_, '_> {
    pub(super) fn find(
        &self,
        host: &Host<'_>,
        syntax: &mut prototype_fields::Syntax,
        work: &mut usize,
    ) -> Result<Option<ExtensionFactory>, FirstSliceError> {
        let written = host.witness;
        let route = host.route;
        let Some(import) = self
            .source(&written.source)
            .and_then(|source| source.reference(written.import.local))
        else {
            return Ok(None);
        };
        let mut settled = None;
        for program in &self.result.programs {
            check_cancellation(self.cancellation)?;
            if !program
                .default_function_constructions
                .as_ref()
                .is_some_and(|group| selected(group, written, route))
            {
                continue;
            }
            let Some(calls) = &program.direct_imported_function_calls else {
                return Ok(None);
            };
            let Some(found) = self.installed(route, calls, import.clone(), syntax, work)? else {
                return Ok(None);
            };
            if settled.as_ref().is_some_and(|existing| existing != &found) {
                return Ok(None);
            }
            settled = Some(found);
        }
        Ok(settled)
    }

    pub(super) fn source(&self, path: &str) -> Option<&Source<'_>> {
        self.sources.get(path.strip_prefix(PROJECT)?)
    }

    fn installed(
        &self,
        route: &TypeScriptProgramDefaultFunctionRoute,
        calls: &[TypeScriptProgramDirectImportedFunctionCall],
        import: SourceRef,
        syntax: &mut prototype_fields::Syntax,
        work: &mut usize,
    ) -> Result<Option<ExtensionFactory>, FirstSliceError> {
        let mut proven = None;
        for hop in &route.hops {
            check_cancellation(self.cancellation)?;
            let Some((consumer, local)) =
                self.source(&hop.path).zip(hop.import.map(|row| row.local))
            else {
                continue;
            };
            let Some(binding) = consumer.reference(local) else {
                continue;
            };
            for row in calls.iter().filter(|row| row.source == hop.path) {
                check_cancellation(self.cancellation)?;
                let Some(invocation) = consumer.reference(row.call) else {
                    continue;
                };
                if !self.forwards(consumer, &invocation, Some(&binding), None, syntax, work)? {
                    continue;
                }
                let Some(provider) = self.source(&row.target.path) else {
                    continue;
                };
                let Some(function) = provider.reference(row.target.declaration) else {
                    continue;
                };
                let Some(InstallationEvidence {
                    mut inputs,
                    mut evidence,
                }) = self.terminal_installation(row, calls, provider, &function, syntax, work)?
                else {
                    continue;
                };
                inputs.extend([consumer.full.clone(), provider.full.clone()]);
                inputs.sort_unstable();
                inputs.dedup();
                evidence.extend([invocation, binding.clone(), function]);
                evidence.sort_unstable();
                evidence.dedup();
                if proven
                    .replace(ExtensionFactory {
                        import: import.clone(),
                        inputs,
                        evidence,
                    })
                    .is_some()
                {
                    return Ok(None);
                }
            }
        }
        Ok(proven)
    }

    pub(super) fn forwards(
        &self,
        source: &Source<'_>,
        invocation: &SourceRef,
        binding: Option<&SourceRef>,
        owner: Option<&SourceRef>,
        syntax: &mut prototype_fields::Syntax,
        work: &mut usize,
    ) -> Result<bool, FirstSliceError> {
        let Some(parsed) = syntax.tree(source, self.routes, work, self.cancellation)? else {
            return Ok(false);
        };
        parsed
            .forwards_vue_constructor(
                invocation.span(),
                binding.map(SourceRef::span),
                owner.map(SourceRef::span),
                source.snapshot.content(),
                work,
                self.cancellation,
            )
            .map_err(|_| {
                current_cancellation(self.cancellation).unwrap_or(FirstSliceError::Adapter)
            })
    }

    fn terminal_installation(
        &self,
        row: &TypeScriptProgramDirectImportedFunctionCall,
        calls: &[TypeScriptProgramDirectImportedFunctionCall],
        provider: &Source<'_>,
        function: &SourceRef,
        syntax: &mut prototype_fields::Syntax,
        work: &mut usize,
    ) -> Result<Option<InstallationEvidence>, FirstSliceError> {
        let mut found = self
            .factory(provider, function, syntax, work)?
            .map(|evidence| InstallationEvidence {
                inputs: vec![provider.full.clone()],
                evidence,
            });
        let body = row.target.body;
        for call in calls.iter().filter(|call| {
            call.source == row.target.path
                && body.start < call.call.start
                && call.call.end < body.end
        }) {
            check_cancellation(self.cancellation)?;
            let Some(inline) = provider.reference(call.call) else {
                continue;
            };
            if !self.forwards(provider, &inline, None, Some(function), syntax, work)? {
                continue;
            }
            let Some(leaf) = self.source(&call.target.path) else {
                continue;
            };
            let Some(declaration) = leaf.reference(call.target.declaration) else {
                continue;
            };
            if let Some(mut evidence) = self.factory(leaf, &declaration, syntax, work)? {
                evidence.extend([inline, declaration]);
                if found
                    .replace(InstallationEvidence {
                        inputs: vec![leaf.full.clone()],
                        evidence,
                    })
                    .is_some()
                {
                    return Ok(None);
                }
            }
        }
        Ok(found)
    }

    fn factory(
        &self,
        source: &Source<'_>,
        function: &SourceRef,
        syntax: &mut prototype_fields::Syntax,
        work: &mut usize,
    ) -> Result<Option<Vec<SourceRef>>, FirstSliceError> {
        let Some(parsed) = syntax.tree(source, self.routes, work, self.cancellation)? else {
            return Ok(None);
        };
        let witness = parsed
            .installed_vue_option_factory(
                function.span(),
                source.snapshot.content(),
                work,
                self.cancellation,
            )
            .map_err(|_| {
                current_cancellation(self.cancellation).unwrap_or(FirstSliceError::Adapter)
            })?;
        Ok(witness.and_then(|witness| {
            [
                witness.installation,
                witness.factory,
                witness.options,
                witness.subclass,
                witness.initializer,
            ]
            .into_iter()
            .map(|span| prototype_fields::from_span(source, span))
            .collect()
        }))
    }
}

pub(super) fn selected(
    group: &rootlight_adapters::typescript_program::TypeScriptProgramDefaultFunctionConstructions,
    written: &TypeScriptProgramDefaultFunctionSite,
    route: &TypeScriptProgramDefaultFunctionRoute,
) -> bool {
    group.sites.iter().any(|item| {
        item.source == written.source
            && item.callee == written.callee
            && item.construction == written.construction
            && item.import == written.import
            && group.routes.get(item.route) == Some(route)
    })
}
