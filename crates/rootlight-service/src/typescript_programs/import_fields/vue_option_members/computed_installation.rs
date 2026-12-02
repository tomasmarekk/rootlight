//! Joins an authored computed registration to the reviewed constructor route.

use super::{subclasses, *};
use rootlight_adapters::typescript_program::TypeScriptProgramDirectImportedFunctionCall;

#[derive(Clone, Eq, PartialEq)]
pub(super) struct Installation {
    pub(super) iterable: SourceRef,
    pub(super) body: SourceRef,
    pub(super) sources: Vec<SourceRef>,
    pub(super) evidence: Vec<SourceRef>,
}

impl subclasses::Roots<'_, '_> {
    pub(super) fn computed_installation(
        &self,
        host: &Host<'_>,
        syntax: &mut prototype_fields::Syntax,
        work: &mut usize,
    ) -> Result<Option<Installation>, FirstSliceError> {
        let written = host.witness;
        let route = host.route;
        let mut settled = None;
        for program in &self.result.programs {
            check_cancellation(self.cancellation)?;
            if !program
                .default_function_constructions
                .as_ref()
                .is_some_and(|group| subclasses::selected(group, written, route))
            {
                continue;
            }
            let Some(calls) = &program.direct_imported_function_calls else {
                return Ok(None);
            };
            let mut found = None;
            for hop in &route.hops {
                check_cancellation(self.cancellation)?;
                let Some(source) = self.source(&hop.path) else {
                    continue;
                };
                let Some(binding) = hop.import.and_then(|row| source.reference(row.local)) else {
                    continue;
                };
                for row in calls.iter().filter(|row| row.source == hop.path) {
                    check_cancellation(self.cancellation)?;
                    let Some(call) = source.reference(row.call) else {
                        continue;
                    };
                    if !self.forwards(source, &call, Some(&binding), None, syntax, work)? {
                        continue;
                    }
                    if let Some(mut installation) =
                        self.registered_call(row, calls, syntax, work)?
                    {
                        installation.sources.push(source.full.clone());
                        installation.evidence.extend([call, binding.clone()]);
                        if found.replace(installation).is_some() {
                            return Ok(None);
                        }
                    }
                }
            }
            let Some(mut installation) = found else {
                return Ok(None);
            };
            installation.sources.sort_unstable();
            installation.sources.dedup();
            installation.evidence.sort_unstable();
            installation.evidence.dedup();
            if settled.as_ref().is_some_and(|prior| prior != &installation) {
                return Ok(None);
            }
            settled = Some(installation);
        }
        Ok(settled)
    }

    fn registered_call(
        &self,
        root: &TypeScriptProgramDirectImportedFunctionCall,
        calls: &[TypeScriptProgramDirectImportedFunctionCall],
        syntax: &mut prototype_fields::Syntax,
        work: &mut usize,
    ) -> Result<Option<Installation>, FirstSliceError> {
        let Some(source) = self.source(&root.target.path) else {
            return Ok(None);
        };
        let Some(function) = source.reference(root.target.declaration) else {
            return Ok(None);
        };
        let mut found = self.installed_callable(source, &function, syntax, work)?;
        let body = root.target.body;
        for row in calls.iter().filter(|row| {
            row.source == root.target.path && body.start < row.call.start && row.call.end < body.end
        }) {
            check_cancellation(self.cancellation)?;
            let Some(call) = source.reference(row.call) else {
                continue;
            };
            if !self.forwards(source, &call, None, Some(&function), syntax, work)? {
                continue;
            }
            let Some(leaf) = self.source(&row.target.path) else {
                continue;
            };
            let Some(declaration) = leaf.reference(row.target.declaration) else {
                continue;
            };
            if let Some(mut installation) =
                self.installed_callable(leaf, &declaration, syntax, work)?
            {
                installation.sources.push(source.full.clone());
                installation.evidence.extend([call, function.clone()]);
                if found.replace(installation).is_some() {
                    return Ok(None);
                }
            }
        }
        Ok(found)
    }

    fn installed_callable(
        &self,
        source: &Source<'_>,
        declaration: &SourceRef,
        syntax: &mut prototype_fields::Syntax,
        work: &mut usize,
    ) -> Result<Option<Installation>, FirstSliceError> {
        let Some(parsed) = syntax.tree(source, self.routes, work, self.cancellation)? else {
            return Ok(None);
        };
        let hit = parsed
            .computed_callable_installation(
                declaration.span(),
                source.snapshot.content(),
                work,
                self.cancellation,
            )
            .map_err(|_| {
                current_cancellation(self.cancellation).unwrap_or(FirstSliceError::Adapter)
            })?;
        Ok(hit.and_then(|hit| {
            let at = |span| prototype_fields::from_span(source, span);
            Some(Installation {
                iterable: at(hit.iterable)?,
                body: at(hit.value)?,
                sources: vec![source.full.clone()],
                evidence: vec![
                    declaration.clone(),
                    at(hit.receiver)?,
                    at(hit.assignment)?,
                    at(hit.parameter)?,
                ],
            })
        }))
    }
}
