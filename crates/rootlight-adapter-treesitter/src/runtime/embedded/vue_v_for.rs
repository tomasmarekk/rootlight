//! Plans exact physical Vue 2 `v-for` bindings after compiler ownership has been proved.
//! The input is the clean native HTML element preorder for one certified template body.

use std::ops::Range;

type Span = Range<usize>;

#[cfg_attr(test, derive(Default))]
pub(crate) struct TemplateElement {
    pub span: Span,
    pub opening: Span,
    pub tag: Span,
    pub iteration: Option<Span>,
    pub key: Option<Span>,
    pub condition: Option<Span>,
    pub interpolations: Vec<Span>,
    pub unsupported_scope: bool,
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct Definition {
    pub token: Span,
    pub owner: Span,
}

/// Written expression that uses a proved Vue loop alias.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum NativeVueAliasUse {
    /// Collection expression of a nested loop, evaluated in the enclosing scope.
    Collection,
    /// Receiver of a static key binding.
    Key,
    /// Operand of the loop element's own conditional expression.
    Condition,
    /// Receiver of a plain interpolation expression within the loop.
    Interpolation,
}

pub(crate) use NativeVueAliasUse as UseKind;

/// Exact physical token and the local alias definition it refers to.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct NativeVueAliasReference {
    /// Written alias use in host byte coordinates.
    pub token: Span,
    /// Written alias definition in the owning loop.
    pub target: Span,
    /// Expression context in which the use was proved.
    pub kind: NativeVueAliasUse,
}

pub(crate) use NativeVueAliasReference as Reference;

#[derive(Debug, Default, Eq, PartialEq)]
pub(crate) struct ScopePlan {
    pub definitions: Vec<Definition>,
    pub references: Vec<Reference>,
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum ScopeError {
    Geometry,
    WorkLimit,
    SiteLimit,
    Allocation,
    Cancelled,
}

struct Scope {
    span: Span,
    definitions: Range<usize>,
    unsupported: bool,
}

struct Budget<F> {
    work: usize,
    sites: usize,
    cancelled: F,
}

impl<F: FnMut() -> bool> Budget<F> {
    fn work(&mut self, units: usize) -> Result<(), ScopeError> {
        if (self.cancelled)() {
            return Err(ScopeError::Cancelled);
        }
        self.work = self.work.checked_sub(units).ok_or(ScopeError::WorkLimit)?;
        Ok(())
    }

    fn site(&mut self) -> Result<(), ScopeError> {
        self.sites = self.sites.checked_sub(1).ok_or(ScopeError::SiteLimit)?;
        Ok(())
    }
}

fn push<T>(rows: &mut Vec<T>, row: T) -> Result<(), ScopeError> {
    rows.try_reserve(1).map_err(|_| ScopeError::Allocation)?;
    rows.push(row);
    Ok(())
}

fn within(inner: &Span, outer: &Span) -> bool {
    outer.start <= inner.start && inner.start < inner.end && inner.end <= outer.end
}

fn identifier_start(byte: u8) -> bool {
    byte.is_ascii_alphabetic() || matches!(byte, b'_' | b'$')
}

fn identifier_length(bytes: &[u8]) -> Option<usize> {
    if !identifier_start(*bytes.first()?) {
        return None;
    }
    Some(
        bytes
            .iter()
            .take_while(|byte| identifier_start(**byte) || byte.is_ascii_digit())
            .count(),
    )
}

fn binding_word(word: &[u8]) -> bool {
    !matches!(
        word,
        b"arguments"
            | b"await"
            | b"break"
            | b"case"
            | b"catch"
            | b"class"
            | b"const"
            | b"continue"
            | b"debugger"
            | b"default"
            | b"delete"
            | b"do"
            | b"else"
            | b"enum"
            | b"eval"
            | b"export"
            | b"extends"
            | b"false"
            | b"finally"
            | b"for"
            | b"function"
            | b"if"
            | b"implements"
            | b"import"
            | b"in"
            | b"instanceof"
            | b"interface"
            | b"let"
            | b"new"
            | b"null"
            | b"package"
            | b"private"
            | b"protected"
            | b"public"
            | b"return"
            | b"static"
            | b"super"
            | b"switch"
            | b"this"
            | b"throw"
            | b"true"
            | b"try"
            | b"typeof"
            | b"var"
            | b"void"
            | b"while"
            | b"with"
            | b"yield"
    )
}

pub(super) fn member_root(source: &[u8], span: Span) -> Option<Span> {
    let written = source.get(span.clone())?;
    let expression = written.trim_ascii();
    let start = span.start + written.len() - written.trim_ascii_start().len();
    let mut names = expression.split(|byte| *byte == b'.');
    let root = names.next()?;
    if !binding_word(root)
        || !std::iter::once(root)
            .chain(names)
            .all(|name| identifier_length(name) == Some(name.len()))
    {
        return None;
    }
    Some(start..start + root.len())
}

struct Iteration {
    aliases: [Option<Span>; 3],
    collection_root: Span,
}

#[derive(Clone, Copy)]
pub(super) enum PlanningMode {
    Keyed,
    Bindings,
}

fn iteration(source: &[u8], span: Span) -> Option<Iteration> {
    let written = source.get(span.clone())?;
    let mut rest = written.trim_ascii_start();
    let parenthesized = rest.starts_with(b"(");
    if parenthesized {
        rest = rest.get(1..)?.trim_ascii_start();
    }
    let mut aliases: [Option<Span>; 3] = [None, None, None];
    let mut count = 0;
    loop {
        let length = identifier_length(rest)?;
        let start = span.end - rest.len();
        let name = rest.get(..length)?;
        if !binding_word(name)
            || aliases
                .iter()
                .flatten()
                .any(|old| source.get(old.clone()) == Some(name))
        {
            return None;
        }
        *aliases.get_mut(count)? = Some(start..start + length);
        count += 1;
        rest = rest.get(length..)?;
        if !parenthesized {
            break;
        }
        rest = rest.trim_ascii_start();
        if let Some(after) = rest.strip_prefix(b")") {
            rest = after;
            break;
        }
        rest = rest.strip_prefix(b",")?.trim_ascii_start();
    }
    if !rest.first()?.is_ascii_whitespace() {
        return None;
    }
    rest = rest.trim_ascii_start();
    let collection = rest
        .strip_prefix(b"in")
        .or_else(|| rest.strip_prefix(b"of"))?;
    if !collection.first()?.is_ascii_whitespace() {
        return None;
    }
    Some(Iteration {
        aliases,
        collection_root: member_root(source, span.end - collection.len()..span.end)?,
    })
}

fn trim_span(source: &[u8], span: Span) -> Span {
    let written = &source[span.clone()];
    let left = span.start + written.len() - written.trim_ascii_start().len();
    left..left + written.trim_ascii().len()
}

fn decimal(source: &[u8]) -> bool {
    !source.is_empty()
        && (source.len() == 1 || source[0] != b'0')
        && source.iter().all(u8::is_ascii_digit)
}

fn binding_list(
    source: &[u8],
    span: Span,
    maximum: usize,
    aliases: &mut Vec<Span>,
    budget: &mut Budget<impl FnMut() -> bool>,
) -> Result<bool, ScopeError> {
    let mut start = span.start;
    for (index, written) in source[span].split(|&byte| byte == b',').enumerate() {
        let token = trim_span(source, start..start + written.len());
        let word = &source[token.clone()];
        if index >= maximum || identifier_length(word) != Some(word.len()) || !binding_word(word) {
            return Ok(false);
        }
        for prior in &*aliases {
            budget.work(word.len())?;
            if &source[prior.clone()] == word {
                return Ok(false);
            }
        }
        if aliases.len() == budget.sites {
            return Err(ScopeError::SiteLimit);
        }
        push(aliases, token)?;
        start += written.len() + 1;
    }
    Ok(true)
}

struct FullIteration {
    aliases: Vec<Span>,
    collection_root: Option<Span>,
}

fn full_iteration(
    source: &[u8],
    value: Span,
    budget: &mut Budget<impl FnMut() -> bool>,
) -> Result<Option<FullIteration>, ScopeError> {
    let Some(separator) = source[value.clone()].windows(4).position(|window| {
        window[0].is_ascii_whitespace()
            && matches!(&window[1..3], b"in" | b"of")
            && window[3].is_ascii_whitespace()
    }) else {
        return Ok(None);
    };
    let split = value.start + separator;
    let mut bindings = trim_span(source, value.start..split);
    let collection = trim_span(source, split + 3..value.end);
    let collection_root = member_root(source, collection.clone());
    if collection_root.is_none() && !decimal(&source[collection]) {
        return Ok(None);
    }
    if source[bindings.clone()].starts_with(b"(") {
        if !source[bindings.clone()].ends_with(b")") || bindings.len() < 2 {
            return Ok(None);
        }
        bindings = trim_span(source, bindings.start + 1..bindings.end - 1);
    }
    let mut aliases = Vec::new();
    if let Some(closer) = match source[bindings.clone()].first() {
        Some(b'{') => Some(b'}'),
        Some(b'[') => Some(b']'),
        _ => None,
    } {
        let Some(close) = source[bindings.clone()]
            .iter()
            .position(|&byte| byte == closer)
        else {
            return Ok(None);
        };
        let close = bindings.start + close;
        if !binding_list(
            source,
            bindings.start + 1..close,
            usize::MAX,
            &mut aliases,
            budget,
        )? {
            return Ok(None);
        }
        let trailing = trim_span(source, close + 1..bindings.end);
        if !trailing.is_empty()
            && (!source[trailing.clone()].starts_with(b",")
                || !binding_list(
                    source,
                    trailing.start + 1..trailing.end,
                    2,
                    &mut aliases,
                    budget,
                )?)
        {
            return Ok(None);
        }
    } else if !binding_list(source, bindings, 3, &mut aliases, budget)? {
        return Ok(None);
    }
    Ok(Some(FullIteration {
        aliases,
        collection_root,
    }))
}

pub(super) fn authored_binding_tokens(
    source: &[u8],
    value: Span,
    remaining: &mut usize,
    sites: usize,
    cancelled: impl FnMut() -> bool,
) -> Result<Option<Vec<Span>>, ScopeError> {
    let mut budget = Budget {
        work: *remaining,
        sites,
        cancelled,
    };
    let result = budget
        .work(value.len())
        .and_then(|()| full_iteration(source, value, &mut budget));
    *remaining = if matches!(result, Err(ScopeError::WorkLimit)) {
        0
    } else {
        budget.work
    };
    result.map(|iteration| iteration.map(|iteration| iteration.aliases))
}

fn condition_roots(source: &[u8], value: Span) -> Option<[Option<Span>; 2]> {
    if let Some(root) = member_root(source, value.clone()) {
        return Some([Some(root), None]);
    }
    let written = &source[value.clone()];
    let position = written
        .iter()
        .position(|byte| matches!(byte, b'<' | b'>' | b'=' | b'!'))?;
    let operator_length = [
        b"===".as_slice(),
        b"!==",
        b"<=",
        b">=",
        b"==",
        b"!=",
        b"<",
        b">",
    ]
    .into_iter()
    .find(|operator| written[position..].starts_with(operator))?
    .len();
    let split = value.start + position;
    let left = trim_span(source, value.start..split);
    let right = trim_span(source, split + operator_length..value.end);
    let operand = |span: Span| {
        if decimal(&source[span.clone()]) {
            Some(None)
        } else {
            member_root(source, span).map(Some)
        }
    };
    Some([operand(left)?, operand(right)?])
}

fn emit_iteration(
    source: &[u8],
    owner: &Span,
    scopes: &[Scope],
    output: &mut ScopePlan,
    aliases: impl IntoIterator<Item = Span>,
    collection: Option<Span>,
    budget: &mut Budget<impl FnMut() -> bool>,
) -> Result<(), ScopeError> {
    // Vue evaluates the collection before entering its generated callback.
    if let Some(root) = collection {
        reference(source, scopes, output, root, UseKind::Collection, budget)?;
    }
    for token in aliases {
        budget.site()?;
        push(
            &mut output.definitions,
            Definition {
                token,
                owner: owner.clone(),
            },
        )?;
    }
    Ok(())
}

fn reference(
    source: &[u8],
    scopes: &[Scope],
    plan: &mut ScopePlan,
    token: Span,
    kind: UseKind,
    budget: &mut Budget<impl FnMut() -> bool>,
) -> Result<(), ScopeError> {
    let spelling = source.get(token.clone());
    for scope in scopes.iter().rev() {
        budget.work(1)?;
        for target in &plan.definitions[scope.definitions.clone()] {
            budget.work(token.len())?;
            if source.get(target.token.clone()) == spelling {
                budget.site()?;
                return push(
                    &mut plan.references,
                    Reference {
                        token,
                        target: target.token.clone(),
                        kind,
                    },
                );
            }
        }
    }
    Ok(())
}

/// Produce Definition/Reference endpoint pairs within one certified Vue 2 body.
/// `admitted_body` comes from the current-generation consumer and compiler proof.
/// The native caller must mark unsupported scope changes and ambiguous attributes.
/// Input geometry, cancellation, and quota failures discard the entire plan.
pub(super) fn plan(
    source: &[u8],
    admitted_body: Option<Span>,
    elements: &[TemplateElement],
    work: usize,
    sites: usize,
    mode: PlanningMode,
    cancelled: impl FnMut() -> bool,
) -> Result<ScopePlan, ScopeError> {
    let Some(body) = admitted_body else {
        return Ok(ScopePlan::default());
    };
    if !within(&body, &(0..source.len())) {
        return Err(ScopeError::Geometry);
    }
    let mut budget = Budget {
        work,
        sites,
        cancelled,
    };
    let mut output = ScopePlan::default();
    let mut scopes: Vec<Scope> = Vec::new();
    let mut previous_start = None;
    for element in elements {
        budget.work(1)?;
        if !within(&element.span, &body)
            || previous_start.is_some_and(|start| start >= element.span.start)
            || [&element.iteration, &element.key, &element.condition]
                .into_iter()
                .flatten()
                .chain(&element.interpolations)
                .any(|value| !within(value, &element.span))
            || element
                .iteration
                .as_ref()
                .zip(element.key.as_ref())
                .is_some_and(|(left, right)| left.start < right.end && right.start < left.end)
        {
            return Err(ScopeError::Geometry);
        }
        previous_start = Some(element.span.start);
        while scopes
            .last()
            .is_some_and(|scope| scope.span.end <= element.span.start)
        {
            budget.work(1)?;
            scopes.pop();
        }
        if scopes
            .last()
            .is_some_and(|scope| !within(&element.span, &scope.span))
        {
            return Err(ScopeError::Geometry);
        }
        let mut unsupported =
            element.unsupported_scope || scopes.last().is_some_and(|scope| scope.unsupported);
        let condition = if !unsupported && let Some(value) = &element.condition {
            budget.work(value.len())?;
            let condition = condition_roots(source, value.clone());
            unsupported = condition.is_none();
            condition
        } else {
            None
        };
        let before = output.definitions.len();
        if !unsupported && let Some(value) = &element.iteration {
            budget.work(value.len())?;
            match mode {
                PlanningMode::Keyed => match iteration(source, value.clone()) {
                    Some(loop_) => emit_iteration(
                        source,
                        &element.span,
                        &scopes,
                        &mut output,
                        loop_.aliases.into_iter().flatten(),
                        Some(loop_.collection_root),
                        &mut budget,
                    )?,
                    None => unsupported = true,
                },
                PlanningMode::Bindings => match full_iteration(source, value.clone(), &mut budget)?
                {
                    Some(loop_) => emit_iteration(
                        source,
                        &element.span,
                        &scopes,
                        &mut output,
                        loop_.aliases,
                        loop_.collection_root,
                        &mut budget,
                    )?,
                    None => unsupported = true,
                },
            }
        }
        let end = output.definitions.len();
        push(
            &mut scopes,
            Scope {
                span: element.span.clone(),
                definitions: before..end,
                unsupported,
            },
        )?;
        if !unsupported && let Some(value) = &element.key {
            budget.work(value.len())?;
            if let Some(token) = member_root(source, value.clone()) {
                reference(
                    source,
                    &scopes,
                    &mut output,
                    token,
                    UseKind::Key,
                    &mut budget,
                )?;
            }
        }
        if !unsupported {
            for token in condition.into_iter().flatten().flatten() {
                reference(
                    source,
                    &scopes,
                    &mut output,
                    token,
                    UseKind::Condition,
                    &mut budget,
                )?;
            }
            for expression in &element.interpolations {
                budget.work(expression.len())?;
                if let Some(token) = member_root(source, expression.clone()) {
                    reference(
                        source,
                        &scopes,
                        &mut output,
                        token,
                        UseKind::Interpolation,
                        &mut budget,
                    )?;
                }
            }
        }
    }
    budget.work(0)?;
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan(
        source: &[u8],
        body: Option<Span>,
        elements: &[TemplateElement],
        work: usize,
        sites: usize,
        cancelled: impl FnMut() -> bool,
    ) -> Result<ScopePlan, ScopeError> {
        super::plan(
            source,
            body,
            elements,
            work,
            sites,
            PlanningMode::Keyed,
            cancelled,
        )
    }

    fn find(source: &[u8], text: &[u8], nth: usize) -> Span {
        let start = source
            .windows(text.len())
            .enumerate()
            .filter(|(_, slice)| *slice == text)
            .nth(nth)
            .unwrap()
            .0;
        start..start + text.len()
    }

    fn site(token: Span, target: Span, kind: UseKind) -> Reference {
        Reference {
            token,
            target,
            kind,
        }
    }

    #[test]
    fn benchmark_key_uses_loop_alias_only_in_a_certified_body() {
        let fragment = b"<row v-for=\"item in items\" :key=\"item.id\"";
        let mut source = vec![b' '; 915];
        source[664..664 + fragment.len()].copy_from_slice(fragment);
        let elements = [TemplateElement {
            span: 664..877,
            iteration: Some(676..689),
            key: Some(697..704),
            unsupported_scope: false,
            ..TemplateElement::default()
        }];
        assert_eq!(
            plan(&source, None, &elements, 0, 0, || false).unwrap(),
            ScopePlan::default()
        );
        assert_eq!(
            plan(&source, Some(384..915), &elements, 100, 2, || false).unwrap(),
            ScopePlan {
                definitions: vec![Definition {
                    token: 676..680,
                    owner: 664..877
                }],
                references: vec![site(697..701, 676..680, UseKind::Key)],
            }
        );
    }

    #[test]
    fn nested_collection_uses_outer_alias_and_nested_keys_use_nearest_alias() {
        let source = b"<section v-for='(item,index) in list' :key='index'><article v-for='(item,key,index) of item.children' :key='item.id'></article><footer :key='item.id'></footer></section><aside :key='item.id'></aside>";
        let outer = 0..find(source, b"</section>", 0).end;
        let inner = find(source, b"<article", 0).start..find(source, b"</article>", 0).end;
        let tail = find(source, b"<footer", 0).start..find(source, b"</footer>", 0).end;
        let sibling = outer.end..source.len();
        let elements = [
            TemplateElement {
                span: outer,
                iteration: Some(find(source, b"(item,index) in list", 0)),
                key: Some(
                    find(source, b"'index'", 0).start + 1..find(source, b"'index'", 0).end - 1,
                ),
                unsupported_scope: false,
                ..TemplateElement::default()
            },
            TemplateElement {
                span: inner,
                iteration: Some(find(source, b"(item,key,index) of item.children", 0)),
                key: Some(find(source, b"item.id", 0)),
                unsupported_scope: false,
                ..TemplateElement::default()
            },
            TemplateElement {
                span: tail,
                iteration: None,
                key: Some(find(source, b"item.id", 1)),
                unsupported_scope: false,
                ..TemplateElement::default()
            },
            TemplateElement {
                span: sibling,
                iteration: None,
                key: Some(find(source, b"item.id", 2)),
                unsupported_scope: false,
                ..TemplateElement::default()
            },
        ];
        let output = plan(source, Some(0..source.len()), &elements, 500, 20, || false).unwrap();
        let aliases: Vec<_> = output
            .definitions
            .iter()
            .map(|row| row.token.clone())
            .collect();
        assert_eq!(aliases.len(), 5);
        assert_eq!(
            output.references,
            vec![
                site(find(source, b"index", 1), aliases[1].clone(), UseKind::Key),
                site(
                    find(source, b"item", 2),
                    aliases[0].clone(),
                    UseKind::Collection
                ),
                site(find(source, b"item", 3), aliases[2].clone(), UseKind::Key),
                site(find(source, b"item", 4), aliases[0].clone(), UseKind::Key),
            ]
        );
    }

    #[test]
    fn unsupported_nested_iteration_shadows_an_outer_binding_conservatively() {
        for invalid in [
            "({item}, index) of item.children",
            "(item, item) in rows",
            "(a, b, c, d) in rows",
            "item from rows",
            "item in call()",
            "class in rows",
            "item in row?.items",
        ] {
            let text = format!(
                "<ul v-for='item in items'><li v-for='{invalid}' :key='item.id'><span :key='item.id'></span></li></ul>"
            );
            let source = text.as_bytes();
            let elements = [
                TemplateElement {
                    span: 0..source.len(),
                    iteration: Some(find(source, b"item in items", 0)),
                    key: None,
                    unsupported_scope: false,
                    ..TemplateElement::default()
                },
                TemplateElement {
                    span: find(source, b"<li", 0).start..find(source, b"</li>", 0).end,
                    iteration: Some(find(source, invalid.as_bytes(), 0)),
                    key: Some(find(source, b"item.id", 0)),
                    unsupported_scope: false,
                    ..TemplateElement::default()
                },
                TemplateElement {
                    span: find(source, b"<span", 0).start..find(source, b"</span>", 0).end,
                    iteration: None,
                    key: Some(find(source, b"item.id", 1)),
                    unsupported_scope: false,
                    ..TemplateElement::default()
                },
            ];
            let output = plan(source, Some(0..source.len()), &elements, 500, 20, || false).unwrap();
            assert_eq!(output.definitions.len(), 1, "{invalid}");
            assert!(output.references.is_empty(), "{invalid}");
        }
    }

    #[test]
    fn an_unsupported_scope_and_nonmember_keys_do_not_receive_references() {
        let source = b"<ul v-for='item in items'><li slot-scope='item' :key='item.id'></li><li :key='item[id]'></li></ul>";
        let elements = [
            TemplateElement {
                span: 0..source.len(),
                iteration: Some(find(source, b"item in items", 0)),
                key: None,
                unsupported_scope: false,
                ..TemplateElement::default()
            },
            TemplateElement {
                span: find(source, b"<li", 0).start..find(source, b"</li>", 0).end,
                iteration: None,
                key: Some(find(source, b"item.id", 0)),
                unsupported_scope: true,
                ..TemplateElement::default()
            },
            TemplateElement {
                span: find(source, b"<li", 1).start..find(source, b"</li>", 1).end,
                iteration: None,
                key: Some(find(source, b"item[id]", 0)),
                unsupported_scope: false,
                ..TemplateElement::default()
            },
        ];
        let output = plan(source, Some(0..source.len()), &elements, 500, 20, || false).unwrap();
        assert_eq!(output.definitions.len(), 1);
        assert!(output.references.is_empty());
    }

    #[test]
    fn invalid_geometry_limits_and_cancellation_discard_the_plan() {
        let source = b"<row v-for='item in rows' :key='item.id'></row>";
        let elements = [TemplateElement {
            span: 0..source.len(),
            iteration: Some(find(source, b"item in rows", 0)),
            key: Some(find(source, b"item.id", 0)),
            unsupported_scope: false,
            ..TemplateElement::default()
        }];
        let body = Some(0..source.len());
        assert_eq!(
            plan(source, Some(1..source.len()), &elements, 500, 20, || false),
            Err(ScopeError::Geometry)
        );
        assert_eq!(
            plan(source, body.clone(), &elements, 5, 20, || false),
            Err(ScopeError::WorkLimit)
        );
        assert_eq!(
            plan(source, body.clone(), &elements, 500, 1, || false),
            Err(ScopeError::SiteLimit)
        );
        let mut checks = 0;
        assert_eq!(
            plan(source, body, &elements, 500, 20, || {
                checks += 1;
                checks == 3
            }),
            Err(ScopeError::Cancelled)
        );
    }
}
