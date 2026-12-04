//! Project authored Python docstring examples into code and retain their byte origins.

use std::ops::{ControlFlow, Range};

use crate::query_pack::{PythonDoctestNamespace, python_first_comprehension_clause};

use super::*;

mod locals;
mod scopes;

#[derive(Clone, Copy)]
struct Origin {
    start: usize,
    end: usize,
}

#[derive(Default)]
struct Projection {
    code: Vec<u8>,
    origins: Vec<Origin>,
}

impl Projection {
    fn write(&mut self, bytes: &[u8], origin: Origin, limit: usize) -> Result<bool, AdapterError> {
        if self.code.len().saturating_add(bytes.len()) > limit {
            return Ok(false);
        }
        self.code
            .try_reserve(bytes.len())
            .map_err(|_| SinkError::AllocationFailed)?;
        self.origins
            .try_reserve(bytes.len())
            .map_err(|_| SinkError::AllocationFailed)?;
        self.code.extend_from_slice(bytes);
        self.origins
            .extend(std::iter::repeat_n(origin, bytes.len()));
        Ok(true)
    }

    fn append(
        &mut self,
        source: &Self,
        span: Range<usize>,
        limit: usize,
    ) -> Result<bool, AdapterError> {
        if self.code.len().saturating_add(span.len()) > limit {
            return Ok(false);
        }
        self.code
            .try_reserve(span.len())
            .map_err(|_| SinkError::AllocationFailed)?;
        self.origins
            .try_reserve(span.len())
            .map_err(|_| SinkError::AllocationFailed)?;
        self.code.extend_from_slice(&source.code[span.clone()]);
        self.origins.extend_from_slice(&source.origins[span]);
        Ok(true)
    }

    fn origin(&self, range: Range<usize>) -> Option<Origin> {
        let last = range.end.checked_sub(1)?;
        if last < range.start {
            return None;
        }
        Some(Origin {
            start: self.origins.get(range.start)?.start,
            end: self.origins.get(last)?.end,
        })
    }
}

enum Escape {
    Literal,
    Decoded(usize, Option<char>),
    Unavailable,
}

fn raw_text_prefix(opening: &[u8]) -> Option<bool> {
    let prefix = opening.split(|byte| matches!(byte, b'\'' | b'"')).next()?;
    match prefix {
        b"" | b"u" | b"U" => Some(false),
        b"r" | b"R" => Some(true),
        _ => None,
    }
}

fn has_text_value(
    node: Node<'_>,
    source: &[u8],
    cancellation: &Cancellation,
) -> Result<bool, AdapterError> {
    let text_token = |node: Node<'_>| {
        node.kind() == "string"
            && node
                .named_child(0)
                .filter(|child| child.kind() == "string_start")
                .and_then(|child| source.get(child.byte_range()))
                .and_then(raw_text_prefix)
                .is_some()
    };
    if node.kind() == "string" {
        return Ok(text_token(node));
    }
    let mut cursor = node.walk();
    for token in node
        .named_children(&mut cursor)
        .filter(|child| child.kind() != "comment")
    {
        cancellation.check()?;
        if !text_token(token) {
            return Ok(false);
        }
    }
    Ok(node.named_child_count() > 0)
}

fn python_escape(raw: &[u8]) -> Escape {
    let Some(&next) = raw.get(1) else {
        return Escape::Literal;
    };
    let control = match next {
        b'\n' => return Escape::Decoded(2, None),
        b'\r' if raw.get(2) == Some(&b'\n') => return Escape::Decoded(3, None),
        b'\\' | b'\'' | b'"' => char::from(next),
        b'a' => '\u{7}',
        b'b' => '\u{8}',
        b'f' => '\u{c}',
        b'n' => '\n',
        b'r' => '\r',
        b't' => '\t',
        b'v' => '\u{b}',
        b'0'..=b'7' => {
            let digits = raw[1..]
                .iter()
                .take(3)
                .take_while(|digit| (b'0'..=b'7').contains(digit));
            let mut end = 1;
            let mut scalar = 0;
            for digit in digits {
                end += 1;
                scalar = scalar * 8 + u32::from(*digit - b'0');
            }
            return Escape::Decoded(end, char::from_u32(scalar));
        }
        b'x' | b'u' | b'U' => {
            let end = match next {
                b'x' => 4,
                b'u' => 6,
                _ => 10,
            };
            let decoded = raw
                .get(2..end)
                .filter(|digits| digits.iter().all(u8::is_ascii_hexdigit))
                .and_then(|hex| std::str::from_utf8(hex).ok())
                .and_then(|hex| u32::from_str_radix(hex, 16).ok())
                .and_then(char::from_u32);
            return decoded.map_or(Escape::Unavailable, |value| {
                Escape::Decoded(end, Some(value))
            });
        }
        b'N' => return Escape::Unavailable,
        _ => return Escape::Literal,
    };
    Escape::Decoded(2, Some(control))
}

fn decode_literal(
    node: Node<'_>,
    source: &[u8],
    projection: &mut Projection,
    limit: usize,
    cancellation: &Cancellation,
) -> Result<bool, AdapterError> {
    let Some(opening) = node
        .named_child(0)
        .filter(|child| child.kind() == "string_start")
    else {
        return Ok(false);
    };
    let Some(closing) = node
        .named_child_count()
        .checked_sub(1)
        .and_then(|index| u32::try_from(index).ok())
        .and_then(|index| node.named_child(index))
        .filter(|child| child.kind() == "string_end")
    else {
        return Ok(false);
    };
    let Some(open) = source.get(opening.byte_range()) else {
        return Ok(false);
    };
    let Some(raw_string) = raw_text_prefix(open) else {
        return Ok(false);
    };
    let start = opening.end_byte();
    let Some(content) = source.get(start..closing.start_byte()) else {
        return Ok(false);
    };
    let mut index = 0;
    while index < content.len() {
        cancellation.check()?;
        let escape = if raw_string || content[index] != b'\\' {
            Escape::Literal
        } else {
            python_escape(&content[index..])
        };
        let mut buffer = [0; 4];
        let (width, decoded) = match escape {
            Escape::Literal => (1, &content[index..index + 1]),
            Escape::Decoded(width, Some(value)) => {
                (width, value.encode_utf8(&mut buffer).as_bytes())
            }
            Escape::Decoded(width, None) => (width, &[][..]),
            Escape::Unavailable => return Ok(false),
        };
        let end = index + width;
        if !projection.write(
            decoded,
            Origin {
                start: start + index,
                end: start + end,
            },
            limit,
        )? {
            return Ok(false);
        }
        index = end;
    }
    Ok(true)
}

fn expanded_tabs(
    source: &Projection,
    limit: usize,
    cancellation: &Cancellation,
) -> Result<Option<Projection>, AdapterError> {
    let text =
        std::str::from_utf8(&source.code).map_err(|_| provider_failure("python-doctest-source"))?;
    let mut output = Projection::default();
    let mut column = 0;
    for (offset, value) in text.char_indices() {
        cancellation.check()?;
        if value == '\t' {
            let spaces = 8 - column % 8;
            if !output.write(&b"        "[..spaces], source.origins[offset], limit)? {
                return Ok(None);
            }
            column += spaces;
        } else {
            if !output.append(source, offset..offset + value.len_utf8(), limit)? {
                return Ok(None);
            }
            column = if matches!(value, '\n' | '\r') {
                0
            } else {
                column + 1
            };
        }
    }
    Ok(Some(output))
}

fn authored_docstring<'tree>(
    owner: Node<'tree>,
    cancellation: &Cancellation,
) -> Result<Option<Node<'tree>>, AdapterError> {
    let suite = match owner.kind() {
        "module" => Some(owner),
        "function_definition" | "class_definition" => owner.child_by_field_name("body"),
        _ => None,
    };
    let Some(suite) = suite else { return Ok(None) };
    let mut cursor = suite.walk();
    let mut statement = None;
    for candidate in suite.named_children(&mut cursor) {
        cancellation.check()?;
        if candidate.kind() != "comment" {
            statement = Some(candidate);
            break;
        }
    }
    let Some(mut statement) = statement.filter(|node| node.kind() == "expression_statement") else {
        return Ok(None);
    };
    while matches!(
        statement.kind(),
        "expression_statement" | "parenthesized_expression"
    ) {
        cancellation.check()?;
        let mut cursor = statement.walk();
        let mut children = statement
            .named_children(&mut cursor)
            .filter(|child| child.kind() != "comment");
        let Some(child) = children.next().filter(|_| children.next().is_none()) else {
            return Ok(None);
        };
        statement = child;
    }
    Ok(matches!(statement.kind(), "string" | "concatenated_string").then_some(statement))
}

fn decoded_docstring(
    node: Node<'_>,
    source: &[u8],
    limit: usize,
    cancellation: &Cancellation,
) -> Result<Option<Projection>, AdapterError> {
    let mut decoded = Projection::default();
    if node.kind() == "string" {
        if !decode_literal(node, source, &mut decoded, limit, cancellation)? {
            return Ok(None);
        }
    } else {
        let mut cursor = node.walk();
        for token in node
            .named_children(&mut cursor)
            .filter(|child| child.kind() != "comment")
        {
            cancellation.check()?;
            if token.kind() != "string"
                || !decode_literal(token, source, &mut decoded, limit, cancellation)?
            {
                return Ok(None);
            }
        }
    }
    if !decoded.code.contains(&b'\t') {
        return Ok(Some(decoded));
    }
    expanded_tabs(&decoded, limit, cancellation)
}

fn each_example(
    decoded: &Projection,
    limit: usize,
    cancellation: &Cancellation,
    mut consume: impl FnMut(&Projection, bool) -> Result<(), AdapterError>,
) -> Result<bool, AdapterError> {
    let mut example = Projection::default();
    let mut indentation = None;
    let mut offset = 0;
    for line in decoded.code.split_inclusive(|&byte| byte == b'\n') {
        cancellation.check()?;
        let end = offset + line.len();
        let raw = line.strip_suffix(b"\n").unwrap_or(line);
        let spaces = raw.iter().take_while(|&&byte| byte == b' ').count();
        let rest = &raw[spaces..];
        let primary = rest.starts_with(b">>> ");
        let continuation = indentation == Some(spaces) && rest.starts_with(b"... ");
        if !continuation && indentation.take().is_some() {
            let expects_exception = matches!(
                rest.strip_suffix(b"\r").unwrap_or(rest),
                b"Traceback (most recent call last):" | b"Traceback (innermost last):"
            );
            consume(&example, expects_exception)?;
            example.code.clear();
            example.origins.clear();
        }
        if primary || continuation {
            indentation = Some(spaces);
            let stripped = offset + spaces + rest.len().min(4);
            if !example.append(decoded, stripped..end, limit)? {
                return Ok(false);
            }
        }
        offset = end;
    }
    if indentation.is_some() {
        consume(&example, false)?;
    }
    Ok(true)
}

pub(in crate::runtime) fn extract(
    tree: &Tree,
    request: &ParseRequest<'_>,
    source: &NativeSourceView<'_>,
    traversal: &mut TraversalReport,
    candidates: &mut Vec<QueryCandidate>,
    fence: Option<std::ops::Range<usize>>,
    cancellation: &Cancellation,
) -> Result<EmbeddedExtractionLimits, AdapterError> {
    let bytes = source.as_bytes();
    let mut limits = EmbeddedExtractionLimits::default();
    let written_frame = match &fence {
        Some(range) => bytes
            .get(range.clone())
            .ok_or_else(|| provider_failure("python-doctest-fence-span"))?,
        None => bytes,
    };
    if !written_frame.windows(3).any(|window| window == b">>>") && !written_frame.contains(&b'\\') {
        return Ok(limits);
    }
    let memory = request
        .limits()
        .max_reported_memory_bytes()
        .saturating_sub(source.owned_bytes());
    let projected_bytes = memory / ((std::mem::size_of::<Origin>() + 1) * 6);
    let mut namespace = None;
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&language_for(GrammarFamily::Python))
        .map_err(|_| provider_failure("python-doctest-language"))?;
    let mut docs = request.limits().max_embedded_ranges();
    let mut parse_steps = request.limits().max_syntax_nodes().saturating_mul(8);
    let mut walk = tree.walk();
    loop {
        cancellation.check()?;
        if let Some(doc) = authored_docstring(walk.node(), cancellation)? {
            let written = bytes.get(doc.byte_range()).unwrap_or_default();
            if (written.windows(3).any(|window| window == b">>>") || written.contains(&b'\\'))
                && has_text_value(doc, bytes, cancellation)?
            {
                if let Some(projection) =
                    decoded_docstring(doc, bytes, projected_bytes, cancellation)?
                {
                    let mut reserved = false;
                    let mut changed = PythonDoctestNamespace::unchanged();
                    let mut locals = locals::Locals::default();
                    let first_row = candidates.len();
                    let doc_depth = (walk.depth() as usize).saturating_add(1);
                    if !each_example(
                        &projection,
                        projected_bytes,
                        cancellation,
                        |example, expects_exception| {
                            if !reserved {
                                let Some(remaining) = docs.checked_sub(1) else {
                                    limits.context = true;
                                    return Ok(());
                                };
                                docs = remaining;
                                reserved = true;
                            }
                            if !record_example(
                                &mut parser,
                                example,
                                request,
                                traversal,
                                &mut DoctestBindings {
                                    bytes,
                                    namespace: match &mut namespace {
                                        Some(existing) => existing,
                                        slot @ None => {
                                            let root = tree.root_node();
                                            let maximum = request.limits().max_syntax_nodes();
                                            slot.insert(if let Some(range) = &fence {
                                                PythonDoctestNamespace::scan_in_markdown_fence(
                                                    root,
                                                    bytes,
                                                    range.clone(),
                                                    maximum,
                                                    cancellation,
                                                )?
                                            } else {
                                                PythonDoctestNamespace::scan(
                                                    root,
                                                    bytes,
                                                    maximum,
                                                    true,
                                                    cancellation,
                                                )?
                                            })
                                        }
                                    },
                                    changed: &mut changed,
                                    locals: &mut locals,
                                    expects_exception,
                                },
                                doc_depth,
                                &mut parse_steps,
                                candidates,
                                cancellation,
                            )? {
                                limits.context = true;
                                changed.invalidate();
                            }
                            Ok(())
                        },
                    )? {
                        limits.context = true;
                        changed.invalidate();
                    }
                    locals.finish(
                        &changed,
                        doc,
                        doc_depth,
                        first_row,
                        candidates,
                        cancellation,
                    )?;
                } else if written.windows(3).any(|window| window == b">>>") {
                    limits.context = true;
                }
            }
        }
        if walk.goto_first_child() {
            continue;
        }
        loop {
            if walk.goto_next_sibling() {
                break;
            }
            if !walk.goto_parent() {
                return Ok(limits);
            }
        }
    }
}

struct DoctestBindings<'a> {
    bytes: &'a [u8],
    namespace: &'a PythonDoctestNamespace,
    changed: &'a mut PythonDoctestNamespace,
    locals: &'a mut locals::Locals,
    expects_exception: bool,
}

fn in_transcript_scope(
    mut node: Node<'_>,
    include_first_iterables: bool,
    cancel: &Cancellation,
) -> Result<bool, AdapterError> {
    let mut in_for_iterable = false;
    while let Some(parent) = node.parent() {
        cancel.check()?;
        if matches!(
            parent.kind(),
            "class_definition" | "function_definition" | "lambda"
        ) {
            return Ok(false);
        }
        if matches!(
            parent.kind(),
            "list_comprehension"
                | "set_comprehension"
                | "dictionary_comprehension"
                | "generator_expression"
        ) && !(include_first_iterables
            && in_for_iterable
            && python_first_comprehension_clause(parent, node, || {
                cancel.check()?;
                Ok(true)
            })?)
        {
            return Ok(false);
        }
        in_for_iterable =
            parent.kind() == "for_in_clause" && parent.child_by_field_name("right") == Some(node);
        node = parent;
    }
    Ok(node.kind() == "module")
}

fn skipped_example(code: &[u8], cancellation: &Cancellation) -> Result<bool, AdapterError> {
    let mut skipped = false;
    for line in code.split(|&byte| byte == b'\n') {
        cancellation.check()?;
        let unquoted_tail = line
            .iter()
            .rposition(|byte| matches!(byte, b'\'' | b'"'))
            .map_or(line, |last_quote| &line[last_quote + 1..]);
        let options = unquoted_tail
            .iter()
            .enumerate()
            .filter(|(_, byte)| **byte == b'#')
            .find_map(|(start, _)| {
                unquoted_tail[start + 1..]
                    .trim_ascii_start()
                    .strip_prefix(b"doctest:")
            });
        if let Some(options) = options {
            for option in options.split(|byte| byte.is_ascii_whitespace() || *byte == b',') {
                match option {
                    b"+SKIP" => skipped = true,
                    b"-SKIP" => skipped = false,
                    _ => {}
                }
            }
        }
    }
    Ok(skipped)
}

#[allow(clippy::too_many_arguments)]
fn record_example(
    parser: &mut tree_sitter::Parser,
    source: &Projection,
    request: &ParseRequest<'_>,
    traversal: &mut TraversalReport,
    bindings: &mut DoctestBindings<'_>,
    owner_depth: usize,
    parse_steps: &mut usize,
    candidates: &mut Vec<QueryCandidate>,
    cancellation: &Cancellation,
) -> Result<bool, AdapterError> {
    if *parse_steps == 0 {
        return Ok(false);
    }
    let mut progress = |_: &tree_sitter::ParseState| {
        if cancellation.check().is_err() {
            return ControlFlow::Break(());
        }
        let Some(next) = parse_steps.checked_sub(1) else {
            return ControlFlow::Break(());
        };
        *parse_steps = next;
        ControlFlow::Continue(())
    };
    let mut read =
        |offset: usize, _: tree_sitter::Point| source.code.get(offset..).unwrap_or_default();
    let parsed = parser.parse_with_options(
        &mut read,
        None,
        Some(tree_sitter::ParseOptions::new().progress_callback(&mut progress)),
    );
    cancellation.check()?;
    let Some(tree) = parsed else {
        parser.reset();
        return Ok(false);
    };
    let root = tree.root_node();
    if root.has_error() {
        return Ok(false);
    }
    let mut children = root.walk();
    let has_statement = root
        .named_children(&mut children)
        .any(|statement| statement.kind() != "comment");
    let skipped = skipped_example(&source.code, cancellation)?;
    if has_statement && !skipped {
        bindings.changed.record_changes(
            PythonDoctestNamespace::scan(
                root,
                &source.code,
                request.limits().max_syntax_nodes(),
                true,
                cancellation,
            )?,
            cancellation,
        )?;
    }
    let mut rows = Vec::new();
    let mut nodes = 0usize;
    let mut depth = 0usize;
    let work_limit = request
        .limits()
        .max_syntax_nodes()
        .saturating_sub(traversal.processed_nodes);
    let mut scope_work = work_limit;
    let mut cursor = tree.walk();
    loop {
        cancellation.check()?;
        nodes += 1;
        depth = depth.max(owner_depth.saturating_add(cursor.depth() as usize));
        if scope_work < nodes || request.limits().max_syntax_depth() < depth {
            return Ok(false);
        }
        let current = cursor.node();
        if !skipped {
            bindings.locals.record_use(
                current,
                source,
                bindings.bytes,
                owner_depth.saturating_add(cursor.depth() as usize),
                &mut scope_work,
                cancellation,
            )?;
            if scope_work < nodes {
                return Ok(false);
            }
        }
        if current.kind() == "call"
            && let Some(callee) = current.child_by_field_name("function")
        {
            let expression = crate::query_pack::python_call_expression(callee, cancellation)?;
            if let Some(origin) = source.origin(expression.byte_range()) {
                let syntax = if !skipped
                    && expression.kind() == "identifier"
                    && in_transcript_scope(current, false, cancellation)?
                    && let Some(spelling) = source.code.get(expression.byte_range())
                    && bindings.bytes.get(origin.start..origin.end) == Some(spelling)
                    && bindings.namespace.knows_callable(
                        bindings.changed,
                        spelling,
                        cancellation,
                    )? {
                    "python.doctest_module_callee"
                } else {
                    "python.doctest_callee"
                };
                let mut candidate = QueryCandidate {
                    start: origin.start,
                    end: origin.end,
                    role: StructuralRole::Call,
                    syntax,
                    required: false,
                    native_depth: owner_depth.saturating_add(cursor.depth() as usize),
                };
                let receiver = crate::query_pack::python_generic_receiver(expression)
                    .map(|receiver| (receiver, true))
                    .or_else(|| {
                        crate::query_pack::python_factory_receiver(expression)
                            .map(|receiver| (receiver, false))
                    });
                if !skipped
                    && let Some((receiver, generic)) = receiver
                    && in_transcript_scope(current, false, cancellation)?
                    && let Some(written) = source.origin(receiver.byte_range())
                    && let Some(spelling) = source.code.get(receiver.byte_range())
                    && bindings.bytes.get(written.start..written.end) == Some(spelling)
                    && let Some(marker) = if generic {
                        bindings.namespace.generic_origin(
                            bindings.changed,
                            spelling,
                            candidate,
                            cancellation,
                        )?
                    } else {
                        bindings.namespace.returned_function(
                            bindings.changed,
                            spelling,
                            candidate,
                            cancellation,
                        )?
                    }
                {
                    candidate.syntax = if generic {
                        "python.doctest_generic_origin"
                    } else {
                        "python.doctest_returned_function"
                    };
                    candidate.required = true;
                    rows.try_reserve(2)
                        .map_err(|_| SinkError::AllocationFailed)?;
                    rows.push(marker);
                } else {
                    rows.try_reserve(1)
                        .map_err(|_| SinkError::AllocationFailed)?;
                }
                rows.push(candidate);
            }
        }
        if cursor.goto_first_child() {
            continue;
        }
        loop {
            if cursor.goto_next_sibling() {
                break;
            }
            if !cursor.goto_parent() {
                if has_statement && let Some(origin) = source.origin(root.byte_range()) {
                    bindings.locals.record_example_start(origin.start);
                }
                if !skipped && !bindings.expects_exception {
                    bindings.locals.record_writes(
                        root,
                        source,
                        bindings.bytes,
                        owner_depth.saturating_add(1),
                        &mut scope_work,
                        cancellation,
                    )?;
                }
                if scope_work < nodes {
                    return Ok(false);
                }
                traversal.processed_nodes += nodes + (work_limit - scope_work);
                traversal.max_depth = traversal.max_depth.max(depth);
                try_reserve_cancellable(
                    candidates,
                    rows.len(),
                    cancellation,
                    "python-doctest-captures",
                )?;
                candidates.extend(rows);
                return Ok(true);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authored_prompts_map_code_through_literal_line_joins_and_output_text() {
        let source = b"def task():\n    \"\"\"An example.\\n    >>> start(\\\n        loader(), 2)\n    output(call())\n    >>> finish()\n    \"\"\"\n    return 2\n";
        let cancellation = Cancellation::new();
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&language_for(GrammarFamily::Python))
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let function = tree.root_node().named_child(0).unwrap();
        let doc = authored_docstring(function, &cancellation)
            .unwrap()
            .unwrap();
        let decoded = decoded_docstring(doc, source, 4096, &cancellation)
            .unwrap()
            .unwrap();
        let mut seen = Vec::new();
        assert!(
            each_example(&decoded, 4096, &cancellation, |example, _| {
                let parsed = parser.parse(&example.code, None).unwrap();
                assert!(!parsed.root_node().has_error());
                let call = parsed
                    .root_node()
                    .named_child(0)
                    .unwrap()
                    .named_child(0)
                    .unwrap();
                let name = call.child_by_field_name("function").unwrap();
                let origin = example.origin(name.byte_range()).unwrap();
                seen.push(&source[origin.start..origin.end]);
                Ok(())
            })
            .unwrap()
        );
        assert_eq!(seen, [b"start".as_slice(), b"finish".as_slice()]);
    }
}
