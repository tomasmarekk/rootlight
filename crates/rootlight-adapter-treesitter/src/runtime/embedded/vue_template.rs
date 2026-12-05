//! Derives physical Vue loop syntax from a complete native HTML parse.
//! The caller provides a template body already admitted by compiler evidence.

use std::ops::Range;

use tree_sitter::{Node, Tree};

use super::vue_v_for::{
    self, NativeVueAliasReference, PlanningMode, ScopeError, ScopePlan, TemplateElement,
};

type Span = Range<usize>;

/// Exact physical geometry of one loop's local Definition and own key use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeVueKeyedLoop {
    /// Approved template body in original host bytes.
    pub body: Span,
    /// Entire written loop element.
    pub element: Span,
    /// Opening tag containing the directive and key.
    pub opening: Span,
    /// Written tag name.
    pub tag: Span,
    /// Single simple alias definition.
    pub alias: Span,
    /// Receiver token of the exact key expression.
    pub key_receiver: Span,
}

/// Exact physical Vue loop bindings for one compiler-approved template body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeVueTemplateBindings {
    /// Approved template body in original host bytes.
    pub body: Span,
    /// Supported loops in written order.
    pub loops: Vec<NativeVueLoopBindings>,
}

/// One written loop, its definitions and the exact uses of those definitions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeVueLoopBindings {
    /// Entire written loop element.
    pub element: Span,
    /// Opening tag containing the loop directive.
    pub opening: Span,
    /// Written tag name.
    pub tag: Span,
    /// Local definition tokens in directive order.
    pub definitions: Vec<Span>,
    /// Proved uses of these definitions, including those in nested elements.
    pub references: Vec<NativeVueAliasReference>,
}

/// Keeps only the coherent one-alias, one-key subset of the native scope plan.
pub(super) fn keyed_loop(
    source: &[u8],
    body: Span,
    tree: &Tree,
    extraction_work: usize,
    scope_work: usize,
    sites: usize,
    cancelled: impl FnMut() -> bool,
) -> Result<Option<NativeVueKeyedLoop>, ScopeError> {
    let Some(plan) = plan_for_tree(
        source,
        body.clone(),
        tree,
        ScopeLimits {
            extraction_work,
            scope_work,
            sites,
        },
        PlanningMode::Keyed,
        cancelled,
    )?
    else {
        return Ok(None);
    };
    let ([alias], [reference]) = (plan.definitions.as_slice(), plan.references.as_slice()) else {
        return Ok(None);
    };
    if reference.kind != vue_v_for::UseKind::Key || reference.target != alias.token {
        return Ok(None);
    }
    let Some(mut element) = tree
        .root_node()
        .named_descendant_for_byte_range(alias.owner.start, alias.owner.end)
    else {
        return Ok(None);
    };
    while element.kind() != "element" && element.byte_range() == alias.owner {
        let Some(parent) = element.parent() else {
            return Ok(None);
        };
        element = parent;
    }
    if element.kind() != "element" || element.byte_range() != alias.owner {
        return Ok(None);
    }
    let Some((opening, _)) = opening_tag(source, element) else {
        return Ok(None);
    };
    let opening_span = opening.byte_range();
    let Some(tag) = opening.named_child(0) else {
        return Ok(None);
    };
    if !contains(&opening_span, &alias.token) || !contains(&opening_span, &reference.token) {
        return Ok(None);
    }
    Ok(Some(NativeVueKeyedLoop {
        body,
        element: element.byte_range(),
        opening: opening_span,
        tag: tag.byte_range(),
        alias: alias.token.clone(),
        key_receiver: reference.token.clone(),
    }))
}

pub(super) fn bindings(
    source: &[u8],
    body: Span,
    tree: &Tree,
    extraction_work: usize,
    scope_work: usize,
    sites: usize,
    mut cancelled: impl FnMut() -> bool,
) -> Result<Option<NativeVueTemplateBindings>, ScopeError> {
    let mode = PlanningMode::Bindings;
    let Some(elements) = elements(source, &body, tree, extraction_work, mode, &mut cancelled)?
    else {
        return Ok(None);
    };
    let plan = vue_v_for::plan(
        source,
        Some(body.clone()),
        &elements,
        scope_work,
        sites,
        mode,
        &mut cancelled,
    )?;
    let mut loops: Vec<NativeVueLoopBindings> = Vec::new();
    for definition in &plan.definitions {
        if cancelled() {
            return Err(ScopeError::Cancelled);
        }
        if loops
            .last()
            .is_none_or(|row| row.element != definition.owner)
        {
            let index = elements
                .binary_search_by_key(&definition.owner.start, |row| row.span.start)
                .map_err(|_| ScopeError::Geometry)?;
            let element = &elements[index];
            loops.try_reserve(1).map_err(|_| ScopeError::Allocation)?;
            loops.push(NativeVueLoopBindings {
                element: element.span.clone(),
                opening: element.opening.clone(),
                tag: element.tag.clone(),
                definitions: Vec::new(),
                references: Vec::new(),
            });
        }
        let loop_ = loops.last_mut().ok_or(ScopeError::Geometry)?;
        loop_
            .definitions
            .try_reserve(1)
            .map_err(|_| ScopeError::Allocation)?;
        loop_.definitions.push(definition.token.clone());
    }
    for reference in plan.references {
        if cancelled() {
            return Err(ScopeError::Cancelled);
        }
        let definition = plan
            .definitions
            .binary_search_by_key(&reference.target.start, |row| row.token.start)
            .map_err(|_| ScopeError::Geometry)?;
        let index = loops
            .binary_search_by_key(&plan.definitions[definition].owner.start, |row| {
                row.element.start
            })
            .map_err(|_| ScopeError::Geometry)?;
        let references = &mut loops[index].references;
        references
            .try_reserve(1)
            .map_err(|_| ScopeError::Allocation)?;
        references.push(reference);
    }
    Ok(Some(NativeVueTemplateBindings { body, loops }))
}

pub(super) struct ScopeLimits {
    pub(super) extraction_work: usize,
    pub(super) scope_work: usize,
    pub(super) sites: usize,
}

/// Extract element preorder and plan simple loop bindings in original byte coordinates.
///
/// The tree must be a native HTML parse of exactly the admitted range in `source`.
/// Recovery nodes, ambiguous root ownership and implicit nesting produce no plan.
pub(super) fn plan_for_tree(
    source: &[u8],
    body: Span,
    tree: &Tree,
    limits: ScopeLimits,
    mode: PlanningMode,
    mut cancelled: impl FnMut() -> bool,
) -> Result<Option<ScopePlan>, ScopeError> {
    let Some(elements) = elements(
        source,
        &body,
        tree,
        limits.extraction_work,
        mode,
        &mut cancelled,
    )?
    else {
        return Ok(None);
    };
    vue_v_for::plan(
        source,
        Some(body),
        &elements,
        limits.scope_work,
        limits.sites,
        mode,
        cancelled,
    )
    .map(Some)
}

struct Work<F> {
    remaining: usize,
    cancelled: F,
}

impl<F: FnMut() -> bool> Work<F> {
    fn step(&mut self) -> Result<(), ScopeError> {
        self.spend(1)
    }

    fn spend(&mut self, units: usize) -> Result<(), ScopeError> {
        if (self.cancelled)() {
            return Err(ScopeError::Cancelled);
        }
        self.remaining = self
            .remaining
            .checked_sub(units)
            .ok_or(ScopeError::WorkLimit)?;
        Ok(())
    }
}

fn contains(outer: &Span, inner: &Span) -> bool {
    outer.start <= inner.start && inner.start < inner.end && inner.end <= outer.end
}

fn elements(
    source: &[u8],
    body: &Span,
    tree: &Tree,
    remaining: usize,
    mode: PlanningMode,
    cancelled: impl FnMut() -> bool,
) -> Result<Option<Vec<TemplateElement>>, ScopeError> {
    let mut work = Work {
        remaining,
        cancelled,
    };
    work.step()?;
    let root = tree.root_node();
    if root.kind() != "document"
        || root.has_error()
        || !contains(&(0..source.len()), body)
        || !contains(body, &root.byte_range())
    {
        return Ok(None);
    }

    let mut cursor = root.walk();
    if !cursor.goto_first_child() {
        return Ok(None);
    }
    let mut rows = Vec::new();
    let mut ancestors = Vec::new();
    let mut root_element = false;
    let mut depth: usize = 1;
    'walk: loop {
        work.step()?;
        let node = cursor.node();
        let span = node.byte_range();
        if node.is_missing() || !contains(body, &span) {
            return Ok(None);
        }
        match node.kind() {
            "element" => {
                if depth == 1 && std::mem::replace(&mut root_element, true) {
                    return Ok(None);
                }
                let Some(element) = element(source, node, mode, &mut work)? else {
                    return Ok(None);
                };
                rows.try_reserve(1).map_err(|_| ScopeError::Allocation)?;
                rows.push(element);
                if cursor.goto_first_child() {
                    if matches!(mode, PlanningMode::Bindings) {
                        ancestors
                            .try_reserve(1)
                            .map_err(|_| ScopeError::Allocation)?;
                        ancestors.push(rows.len() - 1);
                    }
                    depth = depth.checked_add(1).ok_or(ScopeError::Geometry)?;
                    continue;
                }
            }
            "comment" => {}
            "text" if depth > 1 && matches!(mode, PlanningMode::Bindings) => {
                let parent = *ancestors.last().ok_or(ScopeError::Geometry)?;
                interpolations(source, span, &mut rows[parent], &mut work)?;
            }
            "start_tag" | "end_tag" | "self_closing_tag" | "text" | "entity" | "script_element"
            | "style_element"
                if depth > 1 => {}
            _ => return Ok(None),
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() || cursor.node() == root {
                break 'walk;
            }
            work.step()?;
            if matches!(mode, PlanningMode::Bindings) {
                ancestors.pop().ok_or(ScopeError::Geometry)?;
            }
            depth = depth.checked_sub(1).ok_or(ScopeError::Geometry)?;
        }
    }
    Ok(root_element.then_some(rows))
}

fn interpolations(
    source: &[u8],
    span: Span,
    row: &mut TemplateElement,
    work: &mut Work<impl FnMut() -> bool>,
) -> Result<(), ScopeError> {
    work.spend(span.len())?;
    let mut start = span.start;
    while let Some(open) = source[start..span.end]
        .windows(2)
        .position(|pair| pair == b"{{")
    {
        let interior = start + open + 2;
        let Some(close) = source[interior..span.end]
            .windows(2)
            .position(|pair| pair == b"}}")
        else {
            row.unsupported_scope = true;
            break;
        };
        let end = interior + close;
        if interior < end {
            row.interpolations
                .try_reserve(1)
                .map_err(|_| ScopeError::Allocation)?;
            row.interpolations.push(interior..end);
        }
        start = end + 2;
    }
    Ok(())
}

fn opening_tag<'source, 'tree>(
    source: &'source [u8],
    element: Node<'tree>,
) -> Option<(Node<'tree>, &'source [u8])> {
    let opening = element.named_child(0)?;
    let name = tag_name(source, opening)?;
    if opening.start_byte() != element.start_byte() {
        return None;
    }
    match opening.kind() {
        "self_closing_tag" if opening.end_byte() == element.end_byte() => {}
        "start_tag" => {
            let last = u32::try_from(element.named_child_count().checked_sub(1)?).ok()?;
            let closing = element.named_child(last)?;
            if closing.kind() != "end_tag"
                || closing.end_byte() != element.end_byte()
                || !name.eq_ignore_ascii_case(tag_name(source, closing)?)
            {
                return None;
            }
        }
        _ => return None,
    }
    Some((opening, name))
}

fn tag_name<'source>(source: &'source [u8], tag: Node<'_>) -> Option<&'source [u8]> {
    let name = tag.named_child(0)?;
    (name.kind() == "tag_name").then_some(())?;
    source.get(name.byte_range())
}

fn attribute_value(source: &[u8], attribute: Node<'_>) -> Option<Span> {
    let value = attribute.named_child(1)?;
    let span = value.byte_range();
    let raw = source.get(span.clone())?;
    match value.kind() {
        "attribute_value" => Some(span),
        "quoted_attribute_value" => {
            let interior = span.start.checked_add(1)?..span.end.checked_sub(1)?;
            let content = value.named_child(0)?;
            (matches!(raw.first(), Some(b'\'' | b'"'))
                && raw.first() == raw.last()
                && content.kind() == "attribute_value"
                && content.byte_range() == interior)
                .then_some(interior)
        }
        _ => None,
    }
}

pub(super) fn authored_directive_value(
    source: &[u8],
    tree: &Tree,
    token: Span,
    remaining: &mut usize,
    cancelled: impl FnMut() -> bool,
) -> Result<Option<(Span, Span)>, ScopeError> {
    let mut work = Work {
        remaining: *remaining,
        cancelled,
    };
    let result = directive_value(source, tree, token, &mut work);
    *remaining = if result == Err(ScopeError::WorkLimit) {
        0
    } else {
        work.remaining
    };
    result
}

pub(super) fn authored_filter_names(
    source: &[u8],
    tree: &Tree,
    text: Span,
    remaining: &mut usize,
    sites: usize,
    cancelled: impl FnMut() -> bool,
) -> Result<Option<Vec<Span>>, ScopeError> {
    let mut work = Work {
        remaining: *remaining,
        cancelled,
    };
    let result = filter_names(source, tree, text, sites, &mut work);
    *remaining = if result == Err(ScopeError::WorkLimit) {
        0
    } else {
        work.remaining
    };
    result
}

fn filter_names(
    source: &[u8],
    tree: &Tree,
    text: Span,
    sites: usize,
    work: &mut Work<impl FnMut() -> bool>,
) -> Result<Option<Vec<Span>>, ScopeError> {
    let Some(bytes) = source.get(text.clone()) else {
        return Ok(None);
    };
    work.spend(bytes.len())?;
    if !bytes.contains(&b'|') || !bytes.windows(2).any(|pair| pair == b"{{") {
        return Ok(None);
    }
    let Some(node) = tree
        .root_node()
        .named_descendant_for_byte_range(text.start, text.end)
        .filter(|node| node.kind() == "text" && node.byte_range() == text)
    else {
        return Ok(None);
    };
    if !filter_dialect(source, node, work)? {
        return Ok(None);
    }
    // Record simple written pipelines on member paths. Call arguments and
    // arbitrary expressions need a Vue expression parser to fix token custody.
    let mut names = Vec::new();
    let mut rest = bytes;
    while let Some(open) = rest.windows(2).position(|pair| pair == b"{{") {
        work.step()?;
        let expression = &rest[open + 2..];
        let Some(close) = expression.windows(2).position(|pair| pair == b"}}") else {
            break;
        };
        let expression_start = text.end - expression.len();
        rest = &expression[close + 2..];
        let mut fields = expression[..close].split(|&byte| byte == b'|');
        let base = fields.next().unwrap_or_default();
        if !base
            .trim_ascii()
            .split(|&byte| byte == b'.')
            .all(identifier)
        {
            continue;
        }
        let before = names.len();
        let mut offset = expression_start + base.len() + 1;
        for field in fields {
            let name = field.trim_ascii();
            if !identifier(name) {
                names.truncate(before);
                break;
            }
            if names.len() == sites {
                return Err(ScopeError::SiteLimit);
            }
            let start = offset + field.len() - field.trim_ascii_start().len();
            names.try_reserve(1).map_err(|_| ScopeError::Allocation)?;
            names.push(start..start + name.len());
            offset += field.len() + 1;
        }
    }
    Ok((!names.is_empty()).then_some(names))
}

fn filter_dialect(
    source: &[u8],
    text: Node<'_>,
    work: &mut Work<impl FnMut() -> bool>,
) -> Result<bool, ScopeError> {
    let mut marker = false;
    let mut ancestor = text.parent();
    while let Some(node) = ancestor.filter(|node| node.kind() == "element") {
        work.step()?;
        let Some((opening, _)) = opening_tag(source, node) else {
            return Ok(false);
        };
        let mut cursor = opening.walk();
        for attribute in opening.named_children(&mut cursor).skip(1) {
            work.step()?;
            let Some(name) = attribute
                .named_child(0)
                .filter(|name| name.kind() == "attribute_name")
                .and_then(|name| source.get(name.byte_range()))
            else {
                return Ok(false);
            };
            if [b"v-pre".as_slice(), b"v-html", b"v-text"]
                .iter()
                .any(|directive| name.eq_ignore_ascii_case(directive))
            {
                return Ok(false);
            }
            marker |= match name {
                b"v-for" | b"v-if" | b"v-else-if" | b"v-show" => {
                    attribute_value(source, attribute).is_some()
                }
                b"v-cloak" => true,
                _ => false,
            };
        }
        ancestor = node.parent();
    }
    Ok(marker)
}

fn identifier(bytes: &[u8]) -> bool {
    bytes.split_first().is_some_and(|(&first, rest)| {
        let start = |byte: u8| byte.is_ascii_alphabetic() || matches!(byte, b'_' | b'$');
        start(first)
            && rest
                .iter()
                .all(|&byte| start(byte) || byte.is_ascii_digit())
    })
}

/// Confirm written Vue binding syntax through a distinct use inside the same HTML element.
/// The browser controller and the runtime value of every expression remain unknown.
pub(super) fn corroborates_loop(
    source: &[u8],
    tree: &Tree,
    attribute: &Span,
    aliases: &[Span],
    remaining: &mut usize,
    cancelled: impl FnMut() -> bool,
) -> Result<Option<bool>, ScopeError> {
    let mut work = Work {
        remaining: *remaining,
        cancelled,
    };
    let found = corroborating_use(source, tree, attribute, aliases, &mut work);
    *remaining = if found == Err(ScopeError::WorkLimit) {
        0
    } else {
        work.remaining
    };
    found.map(Some)
}

fn corroborating_use(
    source: &[u8],
    tree: &Tree,
    attribute: &Span,
    aliases: &[Span],
    work: &mut Work<impl FnMut() -> bool>,
) -> Result<bool, ScopeError> {
    work.step()?;
    let Some(owner) = tree
        .root_node()
        .named_descendant_for_byte_range(attribute.start, attribute.end)
        .filter(|node| node.kind() == "attribute" && node.byte_range() == *attribute)
        .and_then(|node| node.parent())
        .and_then(|opening| opening.parent())
        .filter(|node| node.kind() == "element" && !node.has_error())
    else {
        return Ok(false);
    };
    let mut cursor = owner.walk();
    loop {
        work.step()?;
        let node = cursor.node();
        let kind = node.kind();
        let opening = (kind == "element")
            .then(|| opening_tag(source, node))
            .flatten();
        match (kind, opening) {
            ("element", Some((opening, tag))) => {
                let mut blocked = tag.eq_ignore_ascii_case(b"slot");
                let mut replaces_children = false;
                let mut seen = false;
                let mut attrs = opening.walk();
                for attr in opening.named_children(&mut attrs).skip(1) {
                    work.step()?;
                    let Some(name) = attr
                        .named_child(0)
                        .and_then(|key| source.get(key.byte_range()))
                    else {
                        continue;
                    };
                    replaces_children |= matches!(name, b"v-html" | b"v-text");
                    if name == b"v-pre"
                        || name == b"v-slot"
                        || name == b"slot-scope"
                        || name == b"v-scope"
                        || name.starts_with(b"v-slot:")
                        || name.starts_with(b"#")
                        || (name == b"v-for" && node != owner)
                    {
                        blocked = true;
                        break;
                    }
                    if ((name.starts_with(b":") && name.len() > 1)
                        || (name.starts_with(b"v-bind:") && name.len() > 7)
                        || name == b"v-model")
                        && let Some(value) = attribute_value(source, attr)
                    {
                        work.spend(value.len())?;
                        seen |= matches_written_alias(source, value, aliases, work)?;
                    }
                }
                if !blocked {
                    if seen {
                        return Ok(true);
                    }
                    if !replaces_children && cursor.goto_first_child() {
                        continue;
                    }
                }
            }
            ("text", _) => {
                let span = node.byte_range();
                work.spend(span.len())?;
                let mut at = span.start;
                while let Some(begin) = source[at..span.end]
                    .windows(2)
                    .position(|bytes| bytes == b"{{")
                {
                    let interior = at + begin + 2;
                    let Some(end) = source[interior..span.end]
                        .windows(2)
                        .position(|bytes| bytes == b"}}")
                    else {
                        break;
                    };
                    if matches_written_alias(source, interior..interior + end, aliases, work)? {
                        return Ok(true);
                    }
                    at = interior + end + 2;
                }
            }
            _ => {}
        }
        while cursor.node() != owner && !cursor.goto_next_sibling() {
            work.step()?;
            if !cursor.goto_parent() {
                return Ok(false);
            }
        }
        if cursor.node() == owner {
            return Ok(false);
        }
    }
}

fn matches_written_alias(
    source: &[u8],
    value: Span,
    aliases: &[Span],
    work: &mut Work<impl FnMut() -> bool>,
) -> Result<bool, ScopeError> {
    let Some(root) = vue_v_for::member_root(source, value) else {
        return Ok(false);
    };
    for alias in aliases {
        work.step()?;
        if alias.len() == root.len() {
            work.spend(alias.len())?;
            if source[alias.clone()] == source[root.clone()] {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn directive_value(
    source: &[u8],
    tree: &Tree,
    token: Span,
    work: &mut Work<impl FnMut() -> bool>,
) -> Result<Option<(Span, Span)>, ScopeError> {
    work.step()?;
    let Some(name) = tree
        .root_node()
        .named_descendant_for_byte_range(token.start, token.end)
        .filter(|node| node.kind() == "attribute_name" && node.byte_range() == token)
    else {
        return Ok(None);
    };
    let Some(attribute) = name.parent().filter(|node| node.kind() == "attribute") else {
        return Ok(None);
    };
    let Some(opening) = attribute.parent() else {
        return Ok(None);
    };
    let Some(owner) = opening.parent().filter(|node| node.kind() == "element") else {
        return Ok(None);
    };
    let mut element = Some(owner);
    while let Some(node) = element {
        work.step()?;
        let Some((tag, _)) = opening_tag(source, node) else {
            return Ok(None);
        };
        let mut count = 0usize;
        let mut cursor = tag.walk();
        for candidate in tag.named_children(&mut cursor).skip(1) {
            work.step()?;
            let Some(name) = candidate
                .named_child(0)
                .and_then(|node| source.get(node.byte_range()))
            else {
                return Ok(None);
            };
            if name.eq_ignore_ascii_case(b"v-pre") {
                return Ok(None);
            }
            if node == owner && name.eq_ignore_ascii_case(b"v-for") {
                count += 1;
            }
        }
        if node == owner && count != 1 {
            return Ok(None);
        }
        element = node.parent().filter(|parent| parent.kind() == "element");
    }
    Ok(attribute_value(source, attribute).map(|value| (attribute.byte_range(), value)))
}

fn element(
    source: &[u8],
    node: Node<'_>,
    mode: PlanningMode,
    work: &mut Work<impl FnMut() -> bool>,
) -> Result<Option<TemplateElement>, ScopeError> {
    let Some((opening, name)) = opening_tag(source, node) else {
        return Ok(None);
    };
    let Some(tag) = opening.named_child(0) else {
        return Ok(None);
    };
    let mut row = TemplateElement {
        span: node.byte_range(),
        opening: opening.byte_range(),
        tag: tag.byte_range(),
        iteration: None,
        key: None,
        condition: None,
        interpolations: Vec::new(),
        unsupported_scope: name.eq_ignore_ascii_case(b"template")
            || name.eq_ignore_ascii_case(b"slot"),
    };
    let mut iteration_seen = false;
    let mut key_seen = false;
    let mut condition_seen = false;
    let mut cursor = opening.walk();
    for attribute in opening.named_children(&mut cursor).skip(1) {
        work.step()?;
        if attribute.is_extra() {
            continue;
        }
        let Some(name) = attribute
            .named_child(0)
            .filter(|name| attribute.kind() == "attribute" && name.kind() == "attribute_name")
            .and_then(|name| source.get(name.byte_range()))
        else {
            return Ok(None);
        };
        match name {
            b"v-for" => {
                row.iteration = attribute_value(source, attribute);
                row.unsupported_scope |=
                    std::mem::replace(&mut iteration_seen, true) || row.iteration.is_none();
            }
            b":key" | b"v-bind:key" | b"key" => {
                if name != b"key" {
                    row.key = attribute_value(source, attribute);
                }
                row.unsupported_scope |= std::mem::replace(&mut key_seen, true);
            }
            b"v-if" if matches!(mode, PlanningMode::Bindings) => {
                row.condition = attribute_value(source, attribute);
                row.unsupported_scope |=
                    std::mem::replace(&mut condition_seen, true) || row.condition.is_none();
            }
            b"v-pre" | b"slot-scope" | b"scope" | b"inline-template" | b"v-if" | b"v-else"
            | b"v-else-if" | b"v-once" | b"v-slot" => row.unsupported_scope = true,
            name if name.starts_with(b"v-slot:") || name.starts_with(b"#") => {
                row.unsupported_scope = true;
            }
            _ => {}
        }
    }
    row.unsupported_scope |= condition_seen && !iteration_seen;
    Ok(Some(row))
}
