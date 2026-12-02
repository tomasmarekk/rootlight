//! Joins written option members to constructions on the reviewed Vue entry route.

use super::*;
use rootlight_adapters::typescript_program::{
    TypeScriptProgramDefaultFunctionRoute, TypeScriptProgramDefaultFunctionSite,
};
use rootlight_ir::CoverageStatus;

mod computed_installation;
mod computed_members;
mod subclasses;

pub(super) use subclasses::boundaries as add_subclass_boundaries;

const RULE: &str = "typescript.reviewed-vue-option-member/1";
const FORWARDED_RULE: &str = "typescript.reviewed-vue-option-forwarder/1";
const SUBCLASS_RULE: &str = "typescript.reviewed-vue-option-subclass/1";
const MEMBER: &str = "typescript.member_name.reference";
const CONSTRUCTION: &str = "typescript.compiler-default-function-construction/1";

pub(super) struct Host<'a> {
    witness: &'a TypeScriptProgramDefaultFunctionSite,
    route: &'a TypeScriptProgramDefaultFunctionRoute,
    call: SourceRef,
    written: SourceRef,
    initializer: SourceRef,
}

impl<'a> Host<'a> {
    #[expect(
        clippy::too_many_arguments,
        reason = "review authority and native syntax are independently admitted"
    )]
    pub(super) fn reviewed(
        site: &constructions::Construction,
        witness: &'a TypeScriptProgramDefaultFunctionSite,
        route: &'a TypeScriptProgramDefaultFunctionRoute,
        review: &ReviewedVueCompilerExecution,
        sources: &BTreeMap<&str, Source<'_>>,
        routes: &TypeScriptProjectRoutes<'_>,
        syntax: &mut prototype_fields::Syntax,
        work: &mut usize,
        cancel: &Cancellation,
    ) -> Result<Option<Self>, FirstSliceError> {
        let [entry, runtime, _] = review.endpoints();
        let [first, second, ..] = route.hops.as_slice() else {
            return Ok(None);
        };
        if first.path != entry.virtual_path
            || second.path != runtime.virtual_path
            || !site.inputs.contains(&entry.source)
            || !site.inputs.contains(&runtime.source)
        {
            return Ok(None);
        }
        let Some(source) = route
            .target
            .path
            .strip_prefix(PROJECT)
            .and_then(|path| sources.get(path))
        else {
            return Ok(None);
        };
        let Some(parsed) = syntax.tree(source, routes, work, cancel)? else {
            return Ok(None);
        };
        let Some(initializer) = parsed
            .vue_option_initializer(
                site.declaration.span(),
                source.snapshot.content(),
                work,
                cancel,
            )
            .map_err(|_| current_cancellation(cancel).unwrap_or(FirstSliceError::Adapter))?
            .and_then(|span| prototype_fields::from_span(source, span))
        else {
            return Ok(None);
        };
        Ok(Some(Self {
            witness,
            route,
            call: site.call.clone(),
            written: site.written.clone(),
            initializer,
        }))
    }
}

struct Forwarded {
    call: SourceRef,
    invocation: SourceRef,
    declaration: SourceRef,
}

struct Subclass {
    receiver: SourceRef,
    invocation: SourceRef,
    proof: subclasses::ExtensionFactory,
}

enum OptionOrigin {
    Direct,
    Forwarded(Forwarded),
    Subclass(Subclass),
}

struct Candidate {
    origin: OptionOrigin,
    host: SourceRef,
    operand: SourceRef,
    initializer: SourceRef,
    options: SourceRef,
    callback: SourceRef,
    member: SourceRef,
    key: SourceRef,
}

#[expect(
    clippy::too_many_arguments,
    reason = "the source, reviewed route, and projection budget are independent"
)]
pub(super) fn project(
    document: &mut NormalizedIrDocument,
    sources: &BTreeMap<&str, Source<'_>>,
    hosts: Vec<Host<'_>>,
    routes: &TypeScriptProjectRoutes<'_>,
    syntax: &mut prototype_fields::Syntax,
    reviewed: (
        &ReviewedVueCompilerExecution,
        &TypeScriptProgramResult,
        &[RustSourceInput],
    ),
    policy: (FactId, &IrLimits),
    work: &mut usize,
    cancel: &Cancellation,
    admission: &mut dyn FnMut(u64) -> Result<(), FirstSliceError>,
) -> Result<(), FirstSliceError> {
    if hosts.is_empty() {
        return Ok(());
    }
    let (compiler, limits) = policy;
    let (review, result, input) = reviewed;
    let host_sites = hosts
        .iter()
        .map(|host| (host.written.span(), host))
        .collect::<BTreeMap<_, _>>();
    let files = host_sites
        .keys()
        .map(|span| span.file())
        .collect::<BTreeSet<_>>();
    let by_id = sources
        .values()
        .filter(|source| files.contains(&source.snapshot.file()))
        .map(|source| (source.snapshot.file(), source))
        .collect::<BTreeMap<_, _>>();
    let mut forwarded = BTreeMap::<FileId, Vec<(&Host<'_>, SourceRef)>>::new();
    let mut constructors = BTreeMap::<FileId, Vec<&Host<'_>>>::new();
    let roots = subclasses::Roots {
        sources,
        routes,
        result,
        cancellation: cancel,
    };
    let mut factories = BTreeMap::new();
    for host in &hosts {
        check_cancellation(cancel)?;
        let file = host.written.span().file();
        constructors.entry(file).or_default().push(host);
        let Some(source) = by_id.get(&file).copied() else {
            continue;
        };
        let Some(parsed) = syntax.tree(source, routes, work, cancel)? else {
            continue;
        };
        if let Some(declaration) = parsed
            .forwarded_vue_option_function(host.written.span(), source.snapshot.content(), cancel)
            .map_err(|_| current_cancellation(cancel).unwrap_or(FirstSliceError::Adapter))?
            .and_then(|span| prototype_fields::from_span(source, span))
        {
            forwarded.entry(file).or_default().push((host, declaration));
        }
    }
    computed_members::project(
        document,
        &by_id,
        &constructors,
        &roots,
        input,
        syntax,
        work,
        review,
        (compiler, limits),
        admission,
    )?;
    let mut candidates = Vec::new();
    let mut requested = BTreeSet::new();
    for site in &document.occurrences {
        check_cancellation(cancel)?;
        if site.role != OccurrenceRole::Reference
            || site.syntax_kind != MEMBER
            || !matches!(site.target, OccurrenceTarget::Unresolved { .. })
        {
            continue;
        }
        let Some(source) = by_id.get(&site.file).copied() else {
            continue;
        };
        let Some(parsed) = syntax.tree(source, routes, work, cancel)? else {
            continue;
        };
        let Some(written) = parsed
            .literal_option_member(site.source.span(), source.snapshot.content(), work, cancel)
            .map_err(|_| current_cancellation(cancel).unwrap_or(FirstSliceError::Adapter))?
        else {
            continue;
        };
        let get = |span| prototype_fields::from_span(source, span);
        let (Some(options), Some(callback), Some(key), Some(member)) = (
            get(written.options),
            get(written.callback),
            get(written.key),
            get(site.source.span()),
        ) else {
            continue;
        };
        if member != site.source {
            continue;
        }
        let (Some(operand), Some(invocation)) = (get(written.operand), get(written.host)) else {
            continue;
        };
        let mut origins = Vec::new();
        if let Some(receiver) = written.subclass_receiver.and_then(get) {
            let mut used = BTreeSet::new();
            for host in constructors.get(&site.file).into_iter().flatten() {
                let key = (
                    host.witness.source.as_str(),
                    host.witness.import.local.start,
                );
                if !used.insert(key) {
                    continue;
                }
                if let std::collections::btree_map::Entry::Vacant(entry) = factories.entry(key) {
                    entry.insert(roots.find(host, syntax, work)?);
                }
                if let Some(proof) = factories.get(&key).and_then(Option::as_ref) {
                    requested.insert((receiver.span(), OccurrenceRole::Read));
                    requested.insert((proof.import.span(), OccurrenceRole::Definition));
                    origins.push((
                        *host,
                        OptionOrigin::Subclass(Subclass {
                            receiver: receiver.clone(),
                            invocation: invocation.clone(),
                            proof: proof.clone(),
                        }),
                    ));
                }
            }
        } else if written.forwarded {
            for (host, declaration) in forwarded.get(&site.file).into_iter().flatten() {
                requested.insert((operand.span(), OccurrenceRole::CallSite));
                origins.push((
                    *host,
                    OptionOrigin::Forwarded(Forwarded {
                        call: operand.clone(),
                        invocation: invocation.clone(),
                        declaration: declaration.clone(),
                    }),
                ));
            }
        } else if let Some(host) = host_sites
            .get(&written.host)
            .copied()
            .filter(|host| host.call.span() == written.operand)
        {
            origins.push((host, OptionOrigin::Direct));
        }
        for (host, origin) in origins {
            for item in [
                (host.call.span(), OccurrenceRole::CallSite),
                (written.key, OccurrenceRole::Definition),
                (member.span(), OccurrenceRole::Reference),
                (member.span(), OccurrenceRole::Read),
                (member.span(), OccurrenceRole::Write),
            ] {
                requested.insert(item);
            }
            candidates.push(Candidate {
                origin,
                host: host.written.clone(),
                operand: host.call.clone(),
                initializer: host.initializer.clone(),
                options: options.clone(),
                callback: callback.clone(),
                member: member.clone(),
                key: key.clone(),
            });
        }
    }
    if candidates.is_empty() {
        return Ok(());
    }
    admission(
        u64::try_from(
            requested
                .len()
                .checked_mul(384)
                .ok_or(FirstSliceError::Limits)?,
        )
        .map_err(|_| FirstSliceError::Limits)?,
    )?;
    let mut sites = BTreeMap::new();
    for site in &document.occurrences {
        check_cancellation(cancel)?;
        let key = (site.source.span(), site.role);
        if requested.contains(&key) {
            insert(&mut sites, key, site);
        }
    }
    let relevant = sites
        .values()
        .copied()
        .flatten()
        .map(|site| site.id)
        .collect::<BTreeSet<_>>();
    let mut occupied = BTreeSet::new();
    let mut exact_calls = BTreeSet::new();
    for edge in &document.relations {
        check_cancellation(cancel)?;
        if let RelationEndpoint::Occurrence(site) = edge.subject
            && relevant.contains(&site)
        {
            occupied.insert(site);
            if edge.predicate == RelationPredicate::Calls
                && let (RelationEndpoint::Entity(target), Some(source)) =
                    (edge.object, edge.evidence.source.as_ref())
            {
                exact_calls.insert((site, target, source));
            }
        }
    }
    let entities = document
        .entities
        .iter()
        .map(|entity| (entity.id, entity))
        .collect::<BTreeMap<_, _>>();
    let producers = document
        .provenance
        .iter()
        .map(|row| (row.id, row))
        .collect::<BTreeMap<_, _>>();
    let mut added = NormalizedIrDocument::empty(document.repository, document.generation);
    let mut removed = NormalizedIrDocument::empty(document.repository, document.generation);
    added.version = document.version;
    removed.version = document.version;
    for site in candidates {
        check_cancellation(cancel)?;
        let at = |source: &SourceRef, role| {
            let item = sites.get(&(source.span(), role)).copied().flatten()?;
            (item.source == *source).then_some(item)
        };
        let (Some(call), Some(declaration), Some(reference)) = (
            at(&site.operand, OccurrenceRole::CallSite),
            at(&site.key, OccurrenceRole::Definition),
            prototype_fields::native_site(&sites, &site.member, OccurrenceRole::Reference, MEMBER),
        ) else {
            continue;
        };
        let (
            OccurrenceTarget::Resolved {
                symbol: constructor,
            },
            OccurrenceTarget::Resolved { symbol: field },
        ) = (&call.target, &declaration.target)
        else {
            continue;
        };
        let (Some(proof), Some(target)) = (producers.get(&call.provenance), entities.get(field))
        else {
            continue;
        };
        if call.syntax_kind != "typescript.configured_constructor.call"
            || proof.producer_kind != ProducerKind::Rule
            || proof.rule.as_deref() != Some(CONSTRUCTION)
            || !proof.derivation_parents.contains(&FactRef::Fact(compiler))
            || !proof
                .derivation_parents
                .contains(&FactRef::Entity(*constructor))
            || !proof.evidence_sources.contains(&site.host)
            || occupied.contains(&reference.id)
            || declaration.syntactic_text_hash != reference.syntactic_text_hash
            || !matches!(target.kind, EntityKind::Method | EntityKind::Field)
            || target.language != "typescript"
            || !target.evidence.source.as_ref().is_some_and(|extent| {
                extent.span().file() == site.options.span().file()
                    && extent.content_hash() == site.options.content_hash()
                    && site.options.span().start_byte() <= extent.span().start_byte()
                    && extent.span().end_byte() <= site.options.span().end_byte()
            })
        {
            continue;
        }
        let mut inputs = proof.input_sources.clone();
        inputs.extend(
            review
                .endpoints()
                .iter()
                .map(|endpoint| endpoint.source.clone()),
        );
        let mut evidence = vec![
            site.host,
            site.options,
            site.callback,
            site.member.clone(),
            site.key,
            site.initializer,
        ];
        let mut parents = vec![
            FactRef::Fact(call.id),
            FactRef::Fact(declaration.id),
            FactRef::Fact(reference.provenance),
            FactRef::Entity(*field),
        ];
        let rule = match site.origin {
            OptionOrigin::Direct => RULE,
            OptionOrigin::Forwarded(forwarded) => {
                let Some(use_site) = at(&forwarded.call, OccurrenceRole::CallSite) else {
                    continue;
                };
                let OccurrenceTarget::Resolved { symbol } = use_site.target else {
                    continue;
                };
                if !matches!(
                    use_site.syntax_kind.as_str(),
                    "typescript.direct_module_call.call"
                        | "typescript.direct_module_call_site.call"
                        | "typescript.call.call"
                ) || !exact_calls.contains(&(use_site.id, symbol, &use_site.source))
                    || !entities.get(&symbol).is_some_and(|entity| {
                        entity.kind == EntityKind::Function
                            && entity.language == "typescript"
                            && entity.evidence.source.as_ref() == Some(&forwarded.declaration)
                    })
                {
                    continue;
                }
                evidence.extend([forwarded.invocation, forwarded.declaration]);
                parents.extend([FactRef::Fact(use_site.id), FactRef::Entity(symbol)]);
                FORWARDED_RULE
            }
            OptionOrigin::Subclass(subclass) => {
                let (Some(receiver), Some(import)) = (
                    at(&subclass.receiver, OccurrenceRole::Read),
                    at(&subclass.proof.import, OccurrenceRole::Definition),
                ) else {
                    continue;
                };
                let OccurrenceTarget::Resolved { symbol } = receiver.target else {
                    continue;
                };
                if receiver.syntax_kind != "typescript.lexical_value.read"
                    || import.target != receiver.target
                    || import.syntactic_text_hash != receiver.syntactic_text_hash
                    || !entities.get(&symbol).is_some_and(|entity| {
                        entity.kind == EntityKind::Import
                            && entity.language == "typescript"
                            && entity.evidence.source.as_ref() == Some(&subclass.proof.import)
                    })
                {
                    continue;
                }
                evidence.extend([
                    subclass.invocation,
                    subclass.receiver,
                    subclass.proof.import,
                ]);
                evidence.extend(subclass.proof.evidence);
                inputs.extend(subclass.proof.inputs);
                parents.extend([
                    FactRef::Fact(receiver.id),
                    FactRef::Fact(import.id),
                    FactRef::Entity(symbol),
                ]);
                SUBCLASS_RULE
            }
        };
        inputs.sort_unstable();
        inputs.dedup();
        evidence.sort_unstable();
        evidence.dedup();
        parents.sort_unstable();
        parents.dedup();
        let mut provenance = ProvenanceRecord {
            id: FactId::from_bytes([0; 20]),
            repository: document.repository,
            generation: document.generation,
            producer_kind: ProducerKind::Rule,
            producer: ProducerIdentity::new(
                "rootlight-vue-option-members",
                "1",
                proof.build_context.digest(),
            )
            .map_err(|_| FirstSliceError::Identity)?,
            binary_digest: review.context().bundle,
            frontend_version: proof.frontend_version.clone(),
            language: "typescript".into(),
            tier: AnalysisTier::TierB,
            build_context: proof.build_context,
            input_sources: inputs,
            evidence_sources: evidence,
            derivation_parents: parents,
            rule: Some(rule.into()),
        };
        provenance.id =
            derive_provenance_record_id(&provenance).map_err(|_| FirstSliceError::Identity)?;
        prototype_fields::replace_site(
            &mut added,
            &mut removed,
            reference,
            &[*field],
            provenance.id,
            RelationPredicate::RefersTo,
            CoverageStatus::Unknown,
        )?;
        for (role, predicate, suffix) in [
            (
                OccurrenceRole::Read,
                RelationPredicate::Reads,
                "_read.reference",
            ),
            (
                OccurrenceRole::Write,
                RelationPredicate::Writes,
                "_write.reference",
            ),
        ] {
            let Some(effect) = at(&site.member, role) else {
                continue;
            };
            let syntax = effect.syntax_kind.as_str();
            let is_native_load =
                role == OccurrenceRole::Read && syntax == "typescript.value_load_member.reference";
            let is_native_effect =
                syntax.starts_with("typescript.unproved_member_") && syntax.ends_with(suffix);
            if !(is_native_load || is_native_effect)
                || occupied.contains(&effect.id)
                || effect.syntactic_text_hash != reference.syntactic_text_hash
                || prototype_fields::native_site(&sites, &site.member, role, syntax).is_none()
            {
                continue;
            }
            prototype_fields::replace_site(
                &mut added,
                &mut removed,
                effect,
                &[*field],
                provenance.id,
                predicate,
                CoverageStatus::Unknown,
            )?;
        }
        added.provenance.push(provenance);
    }
    super::commit_projection(document, removed, added, limits, cancel, admission)
}
