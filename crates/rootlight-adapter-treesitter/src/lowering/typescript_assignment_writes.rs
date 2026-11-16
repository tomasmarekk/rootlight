//! Prove existing lexical targets of written TypeScript object assignments.
//! Raw callable/block scopes remain authoritative even when anonymous callable
//! scopes share a semantic container with an outer Function.

use super::{
    MaterializedEntity, NativeSourceView, derive_occurrence_record_id, derive_relation_record_id,
    lexical_reference_relation, provider_failure, source_for_span,
};
use rootlight_adapter_sdk::{AdapterError, SinkError, SyntaxFact, SyntaxFactKind};
use rootlight_cancel::Cancellation;
use rootlight_ids::{ContentHash, FactId, SymbolId, content_hash};
use rootlight_ir::{
    ContainerRef, EntityKind, EvidenceKind, FactEvidence, FactRef, OccurrenceRecord,
    OccurrenceRole, OccurrenceTarget, RelationEndpoint, RelationPredicate, RelationRecord,
    SourceRef, SourceSpan,
};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    ops::ControlFlow,
};
use tree_sitter::{Node, ParseOptions};

pub(super) const ASSIGNMENT: &str = "typescript.assignment_write.signature";
pub(super) const PATTERN: &str = "typescript.assignment_write_pattern.signature";
pub(super) const WRITE: &str = "typescript.destructuring_assignment.write";
pub(super) const GAP: &str = "typescript-destructuring-assignment-write-unavailable";
const REFERENCE: &str = "typescript.identifier.reference";

pub(super) fn metadata(fact: &SyntaxFact) -> bool {
    matches!(fact.syntax_kind().as_str(), ASSIGNMENT | PATTERN)
}

pub(super) fn contexts(
    facts: &[SyntaxFact],
    cancel: &Cancellation,
) -> Result<HashSet<u64>, AdapterError> {
    let mut output = HashSet::new();
    for fact in facts {
        cancel.check()?;
        match fact.syntax_kind().as_str() {
            ASSIGNMENT => {
                output.insert(fact.local_id());
            }
            PATTERN => {
                output.insert(fact.parent().unwrap_or(fact.local_id()));
            }
            _ => {}
        }
    }
    Ok(output)
}

pub(super) fn candidates(
    facts: &[SyntaxFact],
    cancel: &Cancellation,
) -> Result<HashSet<u64>, AdapterError> {
    let mut patterns = BTreeMap::new();
    for fact in facts {
        cancel.check()?;
        if fact.syntax_kind().as_str() == PATTERN {
            patterns
                .entry((fact.span().file(), fact.span().start_byte()))
                .and_modify(|end: &mut u64| *end = (*end).max(fact.span().end_byte()))
                .or_insert(fact.span().end_byte());
        }
    }
    let mut output = HashSet::new();
    if patterns.is_empty() {
        return Ok(output);
    }
    let mut previous_file = None;
    let mut maximum_end = 0;
    for ((file, _), end) in &mut patterns {
        cancel.check()?;
        if previous_file != Some(*file) {
            maximum_end = 0;
            previous_file = Some(*file);
        }
        maximum_end = maximum_end.max(*end);
        *end = maximum_end;
    }
    for fact in facts {
        cancel.check()?;
        if fact.kind() == SyntaxFactKind::Occurrence
            && fact.syntax_kind().as_str() == REFERENCE
            && patterns
                .range((fact.span().file(), 0)..=(fact.span().file(), fact.span().start_byte()))
                .next_back()
                .is_some_and(|(_, end)| fact.span().end_byte() <= *end)
        {
            output.insert(fact.local_id());
        }
    }
    Ok(output)
}

struct Work {
    remaining: usize,
}
impl Work {
    fn step(&mut self, cancel: &Cancellation) -> Result<bool, AdapterError> {
        cancel.check()?;
        let Some(n) = self.remaining.checked_sub(1) else {
            return Ok(false);
        };
        self.remaining = n;
        Ok(true)
    }
}
fn span(node: Node<'_>, source: &SourceRef) -> Result<SourceSpan, AdapterError> {
    SourceSpan::new(
        source.span().file(),
        u64::try_from(node.start_byte()).map_err(|_| SinkError::AccountingOverflow)?,
        u64::try_from(node.end_byte()).map_err(|_| SinkError::AccountingOverflow)?,
    )
    .map_err(|_| provider_failure("typescript-assignment-write-span"))
}
fn word<'a>(
    node: Node<'_>,
    source: &'a [u8],
    work: &mut Work,
    cancel: &Cancellation,
) -> Result<Option<&'a str>, AdapterError> {
    let Some(raw) = source.get(node.byte_range()) else {
        return Ok(None);
    };
    if !raw
        .first()
        .is_some_and(|b| b.is_ascii_alphabetic() || matches!(b, b'_' | b'$'))
    {
        return Ok(None);
    }
    for chunk in raw.chunks(64) {
        if !work.step(cancel)?
            || !chunk
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$'))
        {
            return Ok(None);
        }
    }
    Ok(std::str::from_utf8(raw).ok())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ScopeKind {
    Program,
    Callable,
    Block,
    Opaque,
}
struct Scope<'a> {
    node: Node<'a>,
    parent: Option<usize>,
    kind: ScopeKind,
    callable: usize,
    barrier: bool,
    binders: HashMap<String, Vec<usize>>,
}
#[derive(Clone, Copy)]
enum BinderKind {
    Parameter,
    Let,
    Barrier,
}
struct Binder<'a> {
    name: Node<'a>,
    declaration: Node<'a>,
    scope: usize,
    kind: BinderKind,
}
struct Census<'a> {
    scopes: Vec<Scope<'a>>,
    scope_at: HashMap<usize, usize>,
    nodes: Vec<Node<'a>>,
    assignments: Vec<(Node<'a>, usize)>,
    binders: Vec<Binder<'a>>,
}

fn scope_kind(node: Node<'_>) -> Option<ScopeKind> {
    Some(match node.kind() {
        "program" => ScopeKind::Program,
        "function_declaration"
        | "function_expression"
        | "generator_function_declaration"
        | "generator_function"
        | "arrow_function"
        | "method_definition" => ScopeKind::Callable,
        "statement_block" | "for_statement" | "for_in_statement" | "catch_clause"
        | "switch_body" | "class_static_block" => ScopeKind::Block,
        "class_declaration" | "class" | "internal_module" | "module" => ScopeKind::Opaque,
        _ => return None,
    })
}
fn scope_label(node: Node<'_>) -> Option<&'static str> {
    Some(match node.kind() {
        "function_declaration" | "generator_function_declaration" => "typescript.function.scope",
        "function_expression" | "generator_function" | "arrow_function" => {
            "typescript.lambda.scope"
        }
        "method_definition" => "typescript.method.scope",
        "statement_block" => "typescript.block.scope",
        "for_statement" | "for_in_statement" => "typescript.for.scope",
        "catch_clause" => "typescript.catch.scope",
        "switch_body" => "typescript.switch.scope",
        "class_static_block" => "typescript.static_block.scope",
        _ => return None,
    })
}

impl<'a> Census<'a> {
    fn new(
        root: Node<'a>,
        work: &mut Work,
        cancel: &Cancellation,
    ) -> Result<Option<Self>, AdapterError> {
        let mut result = Self {
            scopes: Vec::new(),
            scope_at: HashMap::new(),
            nodes: Vec::new(),
            assignments: Vec::new(),
            binders: Vec::new(),
        };
        let mut cursor = root.walk();
        let mut active = Vec::new();
        loop {
            if !work.step(cancel)? {
                return Ok(None);
            }
            let node = cursor.node();
            if node.is_named() {
                result.nodes.push(node);
                if let Some(kind) = scope_kind(node) {
                    let parent = active.last().copied();
                    let index = result.scopes.len();
                    let callable = if matches!(kind, ScopeKind::Program | ScopeKind::Callable) {
                        index
                    } else {
                        parent.map_or(index, |p: usize| result.scopes[p].callable)
                    };
                    result.scopes.push(Scope {
                        node,
                        parent,
                        kind,
                        callable,
                        barrier: kind == ScopeKind::Opaque,
                        binders: HashMap::new(),
                    });
                    active.push(index);
                }
                let Some(&scope) = active.last() else {
                    return Ok(None);
                };
                result.scope_at.insert(node.id(), scope);
                if node.kind() == "assignment_expression"
                    && node
                        .child_by_field_name("left")
                        .is_some_and(|n| n.kind() == "object_pattern")
                {
                    result.assignments.push((node, scope));
                }
            }
            if cursor.goto_first_child() {
                continue;
            }
            loop {
                if scope_kind(cursor.node()).is_some() {
                    active.pop();
                }
                if cursor.goto_next_sibling() {
                    break;
                }
                if !cursor.goto_parent() {
                    return Ok(Some(result));
                }
            }
        }
    }
    fn index_binders(
        &mut self,
        source: &[u8],
        work: &mut Work,
        cancel: &Cancellation,
    ) -> Result<bool, AdapterError> {
        for node in self.nodes.clone() {
            if !work.step(cancel)? {
                return Ok(false);
            }
            let scope = self.scope_at[&node.id()];
            if node.kind() == "with_statement"
                || node.kind() == "call_expression"
                    && node
                        .child_by_field_name("function")
                        .is_some_and(|n| source.get(n.byte_range()) == Some(b"eval"))
            {
                let callable = self.scopes[scope].callable;
                self.scopes[callable].barrier = true;
            }
            if !matches!(
                node.kind(),
                "identifier" | "shorthand_property_identifier_pattern" | "type_identifier"
            ) {
                continue;
            }
            let Some((declaration, mut owner, kind)) = self.binding(node, scope, work, cancel)?
            else {
                continue;
            };
            let Some(name) = word(node, source, work, cancel)? else {
                self.scopes[owner].barrier = true;
                continue;
            };
            if matches!(kind, BinderKind::Barrier)
                && declaration
                    .parent()
                    .is_some_and(|p| p.kind() == "variable_declaration")
            {
                owner = self.scopes[owner].callable;
            }
            let index = self.binders.len();
            self.binders.push(Binder {
                name: node,
                declaration,
                scope: owner,
                kind,
            });
            self.scopes[owner]
                .binders
                .entry(name.to_owned())
                .or_default()
                .push(index);
        }
        Ok(true)
    }
    fn binding(
        &self,
        node: Node<'a>,
        scope: usize,
        work: &mut Work,
        cancel: &Cancellation,
    ) -> Result<Option<(Node<'a>, usize, BinderKind)>, AdapterError> {
        let mut current = node;
        let mut plain = node.kind() == "identifier";
        while let Some(parent) = current.parent() {
            if !work.step(cancel)? {
                return Ok(None);
            }
            match parent.kind() {
                "required_parameter" | "optional_parameter"
                    if parent.child_by_field_name("pattern") == Some(current)
                        || parent.child_by_field_name("name") == Some(current) =>
                {
                    return Ok(Some((
                        node,
                        self.scopes[scope].callable,
                        if plain && current == node && parent.child_by_field_name("value").is_none()
                        {
                            BinderKind::Parameter
                        } else {
                            BinderKind::Barrier
                        },
                    )));
                }
                "arrow_function" if parent.child_by_field_name("parameter") == Some(current) => {
                    return Ok(Some((
                        node,
                        self.scope_at[&parent.id()],
                        if plain && current == node {
                            BinderKind::Parameter
                        } else {
                            BinderKind::Barrier
                        },
                    )));
                }
                "variable_declarator" if parent.child_by_field_name("name") == Some(current) => {
                    let is_let = parent.parent().is_some_and(|p| {
                        p.kind() == "lexical_declaration"
                            && p.child_by_field_name("kind")
                                .is_some_and(|k| k.kind() == "let")
                    });
                    return Ok(Some((
                        parent,
                        scope,
                        if plain && current == node && is_let {
                            BinderKind::Let
                        } else {
                            BinderKind::Barrier
                        },
                    )));
                }
                "catch_clause" if parent.child_by_field_name("parameter") == Some(current) => {
                    return Ok(Some((node, scope, BinderKind::Barrier)));
                }
                "for_in_statement"
                    if parent.child_by_field_name("left") == Some(current)
                        && parent.child_by_field_name("kind").is_some() =>
                {
                    return Ok(Some((node, scope, BinderKind::Barrier)));
                }
                "pair_pattern" if parent.child_by_field_name("value") == Some(current) => {
                    plain = false;
                }
                "assignment_pattern" | "object_assignment_pattern"
                    if parent.child_by_field_name("left") == Some(current) =>
                {
                    plain = false;
                }
                "array_pattern" | "object_pattern" | "rest_pattern" => {
                    plain = false;
                }
                "function_declaration"
                | "generator_function_declaration"
                | "function_expression"
                | "generator_function"
                | "class_declaration"
                | "class"
                    if parent.child_by_field_name("name") == Some(current) =>
                {
                    let own = self.scope_at[&parent.id()];
                    let owner = if matches!(
                        parent.kind(),
                        "function_expression" | "generator_function" | "class"
                    ) {
                        own
                    } else {
                        self.scopes[own].parent.unwrap_or(own)
                    };
                    return Ok(Some((node, owner, BinderKind::Barrier)));
                }
                "enum_declaration" | "internal_module" | "module"
                    if parent.child_by_field_name("name") == Some(current) =>
                {
                    return Ok(Some((node, scope, BinderKind::Barrier)));
                }
                "import_clause" | "namespace_import" | "import_require_clause" | "import_alias" => {
                    return Ok(Some((node, 0, BinderKind::Barrier)));
                }
                "import_specifier" => {
                    let local = parent
                        .child_by_field_name("alias")
                        .or_else(|| parent.child_by_field_name("name"));
                    return Ok((local == Some(current)).then_some((node, 0, BinderKind::Barrier)));
                }
                _ => return Ok(None),
            }
            current = parent;
        }
        Ok(None)
    }
    fn select(
        &self,
        name: &str,
        mut scope: usize,
        position: usize,
        work: &mut Work,
        cancel: &Cancellation,
    ) -> Result<Option<&Binder<'a>>, AdapterError> {
        let callable = self.scopes[scope].callable;
        if self.scopes[callable].barrier {
            return Ok(None);
        }
        loop {
            if !work.step(cancel)? || self.scopes[scope].barrier {
                return Ok(None);
            }
            if let Some(binders) = self.scopes[scope].binders.get(name) {
                if binders.len() != 1 {
                    return Ok(None);
                }
                let binder = &self.binders[binders[0]];
                if self.scopes[binder.scope].callable != callable
                    || matches!(binder.kind, BinderKind::Barrier)
                    || matches!(binder.kind, BinderKind::Let)
                        && binder.declaration.end_byte() > position
                {
                    return Ok(None);
                }
                return Ok(Some(binder));
            }
            let Some(parent) = self.scopes[scope].parent else {
                return Ok(None);
            };
            scope = parent;
        }
    }
}

type Raw<'a> = HashMap<(SyntaxFactKind, SourceSpan), Option<&'a SyntaxFact>>;
fn raw_at<'a>(
    facts: &Raw<'a>,
    kind: SyntaxFactKind,
    source: SourceSpan,
    label: &str,
) -> Option<&'a SyntaxFact> {
    facts
        .get(&(kind, source))
        .copied()
        .flatten()
        .filter(|f| f.syntax_kind().as_str() == label)
}
fn child(fact: &SyntaxFact, parent: &SyntaxFact) -> bool {
    fact.parent() == Some(parent.local_id()) && parent.depth().checked_add(1) == Some(fact.depth())
}

struct Binding {
    target: SymbolId,
    owner: Option<SymbolId>,
    name: SourceSpan,
    assignment: SourceSpan,
    spelling: ContentHash,
    provenance: FactId,
}
pub(super) struct Targets {
    source: SourceRef,
    bindings: HashMap<u64, Binding>,
    pub(super) unavailable: BTreeSet<SourceSpan>,
    pub(super) exhausted: bool,
    remaining: HashMap<SourceSpan, usize>,
}
pub(super) struct CurrentSource<'a, 'b> {
    pub(super) reference: &'a SourceRef,
    pub(super) view: &'a NativeSourceView<'b>,
    pub(super) original: &'a [u8],
    pub(super) maximum: usize,
    pub(super) tsx: bool,
}

impl Targets {
    fn exhaust(&mut self) {
        self.bindings.clear();
        self.remaining.clear();
        self.exhausted = true;
        if self.unavailable.is_empty() {
            self.unavailable.insert(self.source.span());
        }
    }
    pub(super) fn new(
        facts: &[SyntaxFact],
        entities: &HashMap<u64, MaterializedEntity>,
        current: CurrentSource<'_, '_>,
        cancel: &Cancellation,
    ) -> Result<Self, AdapterError> {
        let CurrentSource {
            reference: source,
            view,
            original,
            maximum,
            tsx,
        } = current;
        let mut output = Self {
            source: source.clone(),
            bindings: HashMap::new(),
            unavailable: BTreeSet::new(),
            exhausted: false,
            remaining: HashMap::new(),
        };
        let mut has_context = false;
        // Obligation discovery is independent of proof work: a resource refusal
        // must still disclose contexts whose markers occur later in the stream.
        for fact in facts {
            cancel.check()?;
            if metadata(fact) {
                has_context = true;
            }
            if fact.syntax_kind().as_str() == ASSIGNMENT {
                output.unavailable.insert(view.physical_span(fact.span())?);
            }
        }
        if !has_context {
            return Ok(output);
        }
        let mut work = Work { remaining: maximum };
        let mut markers = HashMap::new();
        let mut patterns = HashMap::new();
        let mut pattern_spans = BTreeSet::new();
        let mut raw = Raw::new();
        for fact in facts {
            if !work.step(cancel)? {
                output.exhaust();
                return Ok(output);
            }
            match fact.syntax_kind().as_str() {
                ASSIGNMENT => {
                    output.unavailable.insert(view.physical_span(fact.span())?);
                    markers
                        .entry(fact.span())
                        .and_modify(|v| *v = None)
                        .or_insert(Some(fact));
                }
                PATTERN => {
                    pattern_spans.insert(fact.span());
                    if let Some(parent) = fact.parent() {
                        patterns
                            .entry(parent)
                            .and_modify(|v| *v = None)
                            .or_insert(Some(fact));
                    }
                }
                _ => {
                    if !super::typescript_object_key_expressions::metadata(fact)
                        && !super::typescript_object_spreads::metadata(fact)
                    {
                        raw.entry((fact.kind(), fact.span()))
                            .and_modify(|v| *v = None)
                            .or_insert(Some(fact));
                    }
                }
            }
        }
        if markers.is_empty() && pattern_spans.is_empty() {
            return Ok(output);
        }
        if source.span().start_byte() != 0
            || u64::try_from(original.len()).ok() != Some(source.span().end_byte())
        {
            return Ok(output);
        }
        let mut hash = blake3::Hasher::new();
        for chunk in original.chunks(4096) {
            if !work.step(cancel)? {
                output.exhaust();
                return Ok(output);
            }
            hash.update(chunk);
        }
        if ContentHash::from_bytes(*hash.finalize().as_bytes()) != source.content_hash() {
            return Ok(output);
        }
        let logical = view.as_bytes();
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(
                &if tsx {
                    tree_sitter_typescript::LANGUAGE_TSX
                } else {
                    tree_sitter_typescript::LANGUAGE_TYPESCRIPT
                }
                .into(),
            )
            .map_err(|_| provider_failure("typescript-assignment-write-grammar"))?;
        let mut exhausted = false;
        let mut progress = |_: &tree_sitter::ParseState| {
            if matches!(work.step(cancel), Ok(true)) {
                ControlFlow::Continue(())
            } else {
                exhausted = true;
                ControlFlow::Break(())
            }
        };
        let mut input =
            |offset: usize, _: tree_sitter::Point| logical.get(offset..).unwrap_or_default();
        let tree = parser.parse_with_options(
            &mut input,
            None,
            Some(ParseOptions::new().progress_callback(&mut progress)),
        );
        cancel.check()?;
        if exhausted {
            output.exhaust();
            return Ok(output);
        }
        let Some(tree) = tree else { return Ok(output) };
        let root = tree.root_node();
        if root.kind() != "program"
            || root.has_error()
            || root.is_missing()
            || root.end_byte() != logical.len()
        {
            return Ok(output);
        }
        let Some(preamble) = logical.get(..root.start_byte()) else {
            return Ok(output);
        };
        let preamble = preamble.strip_prefix(b"\xef\xbb\xbf").unwrap_or(preamble);
        for chunk in preamble.chunks(64) {
            if !work.step(cancel)? {
                output.exhaust();
                return Ok(output);
            }
            if !chunk.iter().all(u8::is_ascii_whitespace) {
                return Ok(output);
            }
        }
        let Some(mut census) = Census::new(root, &mut work, cancel)? else {
            output.exhaust();
            return Ok(output);
        };
        if !census.index_binders(logical, &mut work, cancel)? {
            output.exhaust();
            return Ok(output);
        }
        for &(assignment, scope) in &census.assignments {
            if !work.step(cancel)? {
                output.exhaust();
                return Ok(output);
            }
            let assignment_span = span(assignment, source)?;
            if assignment
                .child_by_field_name("left")
                .is_some_and(|pattern| {
                    span(pattern, source)
                        .ok()
                        .is_some_and(|span| pattern_spans.contains(&span))
                })
                || markers.contains_key(&assignment_span)
            {
                output
                    .unavailable
                    .insert(view.physical_span(assignment_span)?);
            }
            let Some(marker) = markers
                .get(&assignment_span)
                .copied()
                .flatten()
                .filter(|f| f.kind() == SyntaxFactKind::Signature)
            else {
                continue;
            };
            let Some(pattern) = assignment.child_by_field_name("left") else {
                continue;
            };
            let Some(pattern_fact) = patterns.get(&marker.local_id()).copied().flatten() else {
                continue;
            };
            if pattern_fact.kind() != SyntaxFactKind::Signature
                || !child(pattern_fact, marker)
                || pattern_fact.span() != span(pattern, source)?
                || !scope_matches(
                    &census,
                    scope,
                    marker,
                    (&raw, entities),
                    (source, view),
                    &mut work,
                    cancel,
                )?
            {
                continue;
            }
            let mut staged = Vec::new();
            let mut valid = true;
            let mut names = HashSet::new();
            for i in 0..pattern.named_child_count() {
                if !work.step(cancel)? {
                    output.exhaust();
                    return Ok(output);
                }
                let Some(name) = u32::try_from(i).ok().and_then(|i| pattern.named_child(i)) else {
                    valid = false;
                    break;
                };
                if name.kind() == "comment" {
                    continue;
                }
                if name.kind() != "shorthand_property_identifier_pattern" {
                    valid = false;
                    break;
                }
                let Some(text) = word(name, logical, &mut work, cancel)? else {
                    valid = false;
                    break;
                };
                if !names.insert(text) {
                    valid = false;
                    break;
                }
                let Some(binder) =
                    census.select(text, scope, assignment.start_byte(), &mut work, cancel)?
                else {
                    valid = false;
                    break;
                };
                let Some(reference) = raw_at(
                    &raw,
                    SyntaxFactKind::Occurrence,
                    span(name, source)?,
                    REFERENCE,
                ) else {
                    valid = false;
                    break;
                };
                let target_kind = if matches!(binder.kind, BinderKind::Parameter) {
                    EntityKind::Parameter
                } else {
                    EntityKind::Variable
                };
                let Some(declaration) = raw_at(
                    &raw,
                    SyntaxFactKind::Declaration,
                    span(binder.declaration, source)?,
                    if target_kind == EntityKind::Parameter {
                        "typescript.parameter.declaration"
                    } else {
                        "typescript.variable.declaration"
                    },
                ) else {
                    valid = false;
                    break;
                };
                let Some(definition) = raw_at(
                    &raw,
                    SyntaxFactKind::Occurrence,
                    span(binder.name, source)?,
                    "typescript.identifier.definition",
                ) else {
                    valid = false;
                    break;
                };
                let Some(entity) = entities.get(&declaration.local_id()) else {
                    valid = false;
                    break;
                };
                if !child(definition, declaration)
                    || entity.definition_local_id != Some(definition.local_id())
                    || entity.record.kind != target_kind
                    || entity.record.language != "typescript"
                    || entity.record.repository != source.repository()
                    || entity.record.generation != source.generation()
                    || entity.record.canonical_name != text
                    || entity.record.evidence.source.as_ref()
                        != Some(&source_for_span(
                            source,
                            view.physical_span(declaration.span())?,
                        ))
                {
                    valid = false;
                    break;
                }
                if !scope_matches(
                    &census,
                    scope,
                    reference,
                    (&raw, entities),
                    (source, view),
                    &mut work,
                    cancel,
                )? || !scope_matches(
                    &census,
                    binder.scope,
                    declaration,
                    (&raw, entities),
                    (source, view),
                    &mut work,
                    cancel,
                )? {
                    valid = false;
                    break;
                }
                let owner = match entity.record.container {
                    Some(ContainerRef::Entity(id)) => Some(id),
                    _ => None,
                };
                staged.push((
                    reference.local_id(),
                    Binding {
                        target: entity.record.id,
                        owner,
                        name: view.physical_span(reference.span())?,
                        assignment: view.physical_span(assignment_span)?,
                        spelling: content_hash(text.as_bytes()),
                        provenance: entity.record.provenance,
                    },
                ));
            }
            if valid && !staged.is_empty() {
                output
                    .remaining
                    .insert(view.physical_span(assignment_span)?, staged.len());
                output.bindings.extend(staged);
            }
        }
        if work.remaining == 0 {
            output.exhaust();
        }
        Ok(output)
    }

    pub(super) fn adopt(
        &mut self,
        fact: &SyntaxFact,
        physical: SourceSpan,
        occurrence: &OccurrenceRecord,
        cancel: &Cancellation,
    ) -> Result<Option<Adoption>, AdapterError> {
        cancel.check()?;
        let Some(binding) = self.bindings.get(&fact.local_id()) else {
            return Ok(None);
        };
        if physical != binding.name
            || fact.kind() != SyntaxFactKind::Occurrence
            || fact.syntax_kind().as_str() != REFERENCE
            || occurrence.role != OccurrenceRole::Reference
            || occurrence.confidence != super::confidence(super::SYNTAX_CONFIDENCE)?
            || occurrence.syntax_kind != REFERENCE
            || occurrence.source != source_for_span(&self.source, physical)
            || occurrence.enclosing != binding.owner
            || occurrence.provenance != binding.provenance
            || occurrence.syntactic_text_hash != binding.spelling
            || occurrence.evidence.source.as_ref() != Some(&occurrence.source)
            || !matches!(occurrence.target,OccurrenceTarget::Unresolved{text_hash}if text_hash==binding.spelling)
        {
            return Ok(None);
        }
        let mut reference = occurrence.clone();
        reference.target = OccurrenceTarget::Resolved {
            symbol: binding.target,
        };
        reference.id = derive_occurrence_record_id(&reference)
            .map_err(|_| provider_failure("typescript-assignment-reference-id"))?;
        let source = source_for_span(&self.source, binding.assignment);
        let evidence = FactEvidence {
            source: Some(source),
            derivation: vec![FactRef::Entity(binding.target)],
        };
        let mut write = reference.clone();
        write.role = OccurrenceRole::Write;
        write.syntax_kind = WRITE.to_owned();
        write.evidence = evidence.clone();
        write.id = derive_occurrence_record_id(&write)
            .map_err(|_| provider_failure("typescript-assignment-write-id"))?;
        let refers_to = lexical_reference_relation(&reference, binding.target)?;
        let mut writes = RelationRecord {
            id: FactId::from_bytes([0; 20]),
            repository: self.source.repository(),
            generation: self.source.generation(),
            subject: RelationEndpoint::Occurrence(write.id),
            predicate: RelationPredicate::Writes,
            object: RelationEndpoint::Entity(binding.target),
            confidence: write.confidence,
            evidence_kind: EvidenceKind::Derived,
            provenance: binding.provenance,
            evidence,
        };
        writes.id = derive_relation_record_id(&writes)
            .map_err(|_| provider_failure("typescript-assignment-writes-id"))?;
        let Some(remaining) = self.remaining.get_mut(&binding.assignment) else {
            return Ok(None);
        };
        let Some(next) = remaining.checked_sub(1) else {
            return Ok(None);
        };
        *remaining = next;
        if next == 0 {
            self.unavailable.remove(&binding.assignment);
        }
        Ok(Some(Adoption {
            reference,
            write,
            refers_to,
            writes,
        }))
    }
}

fn scope_matches(
    census: &Census<'_>,
    scope: usize,
    fact: &SyntaxFact,
    (raw, entities): (&Raw<'_>, &HashMap<u64, MaterializedEntity>),
    (source, view): (&SourceRef, &NativeSourceView<'_>),
    work: &mut Work,
    cancel: &Cancellation,
) -> Result<bool, AdapterError> {
    if !work.step(cancel)? {
        return Ok(false);
    }
    let scope = &census.scopes[scope];
    if scope.kind == ScopeKind::Program {
        return Ok(true);
    }
    let Some(label) = scope_label(scope.node) else {
        return Ok(false);
    };
    let Some(owner) = raw_at(raw, SyntaxFactKind::Scope, span(scope.node, source)?, label) else {
        return Ok(false);
    };
    if child(fact, owner) {
        return Ok(true);
    }
    let (declaration_label, kind) = match scope.node.kind() {
        "function_declaration" | "generator_function_declaration" => {
            ("typescript.function.declaration", EntityKind::Function)
        }
        "method_definition" => ("typescript.method.declaration", EntityKind::Method),
        _ => return Ok(false),
    };
    let Some(declaration) = raw_at(
        raw,
        SyntaxFactKind::Declaration,
        span(scope.node, source)?,
        declaration_label,
    ) else {
        return Ok(false);
    };
    let Some(name) = scope.node.child_by_field_name("name") else {
        return Ok(false);
    };
    let definition_label = match name.kind() {
        "identifier" => "typescript.identifier.definition",
        "property_identifier" => "typescript.property_identifier.definition",
        _ => return Ok(false),
    };
    let Some(definition) = raw_at(
        raw,
        SyntaxFactKind::Occurrence,
        span(name, source)?,
        definition_label,
    ) else {
        return Ok(false);
    };
    let Some(entity) = entities.get(&declaration.local_id()) else {
        return Ok(false);
    };
    // Named callables insert their same-span Declaration between the raw Scope
    // and formal binders; anonymous arrows have no such Declaration to traverse.
    Ok(child(declaration, owner)
        && child(definition, declaration)
        && child(fact, declaration)
        && entity.record.kind == kind
        && entity.record.language == "typescript"
        && entity.record.repository == source.repository()
        && entity.record.generation == source.generation()
        && entity.definition_local_id == Some(definition.local_id())
        && entity.record.evidence.source.as_ref()
            == Some(&source_for_span(
                source,
                view.physical_span(declaration.span())?,
            )))
}

pub(super) struct Adoption {
    pub(super) reference: OccurrenceRecord,
    pub(super) write: OccurrenceRecord,
    pub(super) refers_to: RelationRecord,
    pub(super) writes: RelationRecord,
}

#[cfg(test)]
mod tests {
    use super::*;
    use rootlight_adapter_sdk::SyntaxKindLabel;
    use rootlight_ids::{FileId, GenerationId, RepositoryId};

    fn fixture() -> (Vec<u8>, SourceRef, Vec<SyntaxFact>, SourceSpan) {
        let text = "function f(cb){let promise;({promise,cb}=incoming)}";
        let bytes = text.as_bytes().to_vec();
        let file = FileId::from_bytes([1; 20]);
        let full = SourceSpan::new(file, 0, u64::try_from(bytes.len()).unwrap()).unwrap();
        let source = SourceRef::new(
            RepositoryId::from_bytes([2; 16]),
            GenerationId::from_bytes([3; 20]),
            full,
            content_hash(&bytes),
            None,
        );
        let start = u64::try_from(text.find("{promise,cb}").unwrap()).unwrap();
        let end = u64::try_from(text.find("=incoming").unwrap() + "=incoming".len()).unwrap();
        let assignment = SourceSpan::new(file, start, end).unwrap();
        let pattern = SourceSpan::new(file, start, start + 12).unwrap();
        let facts = vec![
            SyntaxFact::new(
                1,
                None,
                SyntaxFactKind::Root,
                full,
                0,
                SyntaxKindLabel::new("typescript.program.root").unwrap(),
            ),
            SyntaxFact::new(
                9,
                Some(8),
                SyntaxFactKind::Signature,
                pattern,
                2,
                SyntaxKindLabel::new(PATTERN).unwrap(),
            ),
            SyntaxFact::new(
                8,
                Some(1),
                SyntaxFactKind::Signature,
                assignment,
                1,
                SyntaxKindLabel::new(ASSIGNMENT).unwrap(),
            ),
        ];
        (bytes, source, facts, assignment)
    }

    #[test]
    fn proof_exhaustion_before_first_marker_keeps_all_known_full_obligations() {
        let (bytes, source, facts, assignment) = fixture();
        let cancel = Cancellation::new();
        let view = NativeSourceView::new(&bytes, "utf-8", 1024, 1024, &cancel).unwrap();
        let targets = Targets::new(
            &facts,
            &HashMap::new(),
            CurrentSource {
                reference: &source,
                view: &view,
                original: &bytes,
                maximum: 0,
                tsx: false,
            },
            &cancel,
        )
        .unwrap();
        assert!(targets.exhausted);
        assert!(targets.bindings.is_empty());
        assert_eq!(targets.unavailable, BTreeSet::from([assignment]));
    }

    #[test]
    fn pattern_only_context_has_resource_fallback_and_recovers_full_assignment_without_authority() {
        let (bytes, source, mut facts, assignment) = fixture();
        facts.retain(|fact| fact.syntax_kind().as_str() != ASSIGNMENT);
        let cancel = Cancellation::new();
        let view = NativeSourceView::new(&bytes, "utf-8", 1024, 1024, &cancel).unwrap();
        let limited = Targets::new(
            &facts,
            &HashMap::new(),
            CurrentSource {
                reference: &source,
                view: &view,
                original: &bytes,
                maximum: 0,
                tsx: false,
            },
            &cancel,
        )
        .unwrap();
        assert!(limited.exhausted);
        assert!(limited.bindings.is_empty());
        assert_eq!(limited.unavailable, BTreeSet::from([source.span()]));
        let complete = Targets::new(
            &facts,
            &HashMap::new(),
            CurrentSource {
                reference: &source,
                view: &view,
                original: &bytes,
                maximum: 10000,
                tsx: false,
            },
            &cancel,
        )
        .unwrap();
        assert!(!complete.exhausted);
        assert!(complete.bindings.is_empty());
        assert!(complete.unavailable.contains(&assignment));
    }
}
