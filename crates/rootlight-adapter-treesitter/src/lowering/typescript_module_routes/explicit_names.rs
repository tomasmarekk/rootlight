//! Confirms the written names of complete, supported TypeScript re-export lists.
//! The native route inventory remains the authority for the named statement's module.

use super::*;
use std::ops::ControlFlow;
use tree_sitter::{Node, ParseOptions};

/// One exact written public and remote TypeScript name on a named module route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TypeScriptNamedReexport<'a> {
    /// The name exposed by the barrel.
    pub public: &'a str,
    /// The name to resolve in the target module.
    pub remote: &'a str,
    /// The exact unescaped module name retained for this statement.
    pub module: &'a str,
    /// The full source span of the named export statement.
    pub statement: SourceSpan,
    /// The physical public token, including the alias when present.
    pub public_span: SourceSpan,
    /// The physical remote token.
    pub remote_span: SourceSpan,
}

/// The presence of one explicit name in a completely observed barrel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TypeScriptExplicitNameSelection<'a> {
    /// One written named re-export wins before considering stars.
    Route(TypeScriptNamedReexport<'a>),
    /// More than one written entry reserves the same public name.
    Ambiguous,
    /// The name belongs to a written default expression.
    DefaultAssignment,
    /// Written star routes may still contribute this name.
    NeedsStarClosure,
    /// None of the observed exports can contribute this name.
    Absent,
}

/// Optional name evidence for a completely observed ordinary re-export barrel.
#[derive(Debug)]
pub struct TypeScriptExplicitNameRoutes<'a> {
    named: Vec<TypeScriptNamedReexport<'a>>,
    has_default: bool,
    has_star: bool,
    stars: Option<Vec<(SourceSpan, SourceSpan)>>,
}

impl<'a> TypeScriptExplicitNameRoutes<'a> {
    /// Selects the exact written name without resolving that route's target module.
    #[must_use]
    pub fn select(&self, name: &str) -> TypeScriptExplicitNameSelection<'a> {
        use TypeScriptExplicitNameSelection::{
            Absent, Ambiguous, DefaultAssignment, NeedsStarClosure, Route,
        };

        let start = self.named.partition_point(|row| row.public < name);
        let mut matches = self
            .named
            .iter()
            .skip(start)
            .take_while(|row| row.public == name);
        let default = name == "default" && self.has_default;
        match (matches.next(), matches.next(), default) {
            (Some(_), Some(_), _) | (Some(_), None, true) => Ambiguous,
            (Some(route), None, false) => Route(*route),
            (None, _, true) => DefaultAssignment,
            (None, _, false) if self.has_star && name != "default" => NeedsStarClosure,
            (None, _, false) => Absent,
        }
    }

    /// Returns the ordered statement and string-literal spans of each plain star.
    #[must_use]
    pub fn stars(&self) -> Option<&[(SourceSpan, SourceSpan)]> {
        self.stars.as_deref()
    }

    fn record_names(
        &mut self,
        payload: Node<'_>,
        source: &'a str,
        (statement, module): (SourceSpan, &'a str),
        remaining_work: &mut usize,
        remaining_names: &mut usize,
        cancellation: &Cancellation,
    ) -> Result<bool, AdapterError> {
        let mut specifiers = payload.walk();
        for node in payload
            .named_children(&mut specifiers)
            .filter(|row| !row.is_extra())
        {
            cancellation.check()?;
            if !charge(remaining_work, 1) || !charge(remaining_names, 1) {
                return Ok(false);
            }
            let Some((remote, public)) = plain_names(node) else {
                return Ok(false);
            };
            let (Some(remote_name), Some(public_name), Some(remote_span), Some(public_span)) = (
                written_name(source, remote),
                written_name(source, public),
                physical_span(remote, statement.file()),
                physical_span(public, statement.file()),
            ) else {
                return Ok(false);
            };
            self.named
                .try_reserve(1)
                .map_err(|_| SinkError::AllocationFailed)?;
            self.named.push(TypeScriptNamedReexport {
                public: public_name,
                remote: remote_name,
                module,
                statement,
                public_span,
                remote_span,
            });
        }
        Ok(true)
    }
}

impl<'a> TypeScriptModuleRoutes<'a> {
    /// Reads an optional closed name census for the retained exact TypeScript source.
    ///
    /// Work and result limits apply to this proof independently of the ordinary
    /// module routes. Unsupported and incomplete source has no name evidence.
    /// Written name evidence alone supplies no target binding authority.
    ///
    /// # Errors
    /// Returns an adapter error on allocation failure, cancellation, or grammar failure.
    pub fn explicit_named_exports(
        &self,
        bytes: &'a [u8],
        remaining_work: &mut usize,
        remaining_names: &mut usize,
        cancellation: &Cancellation,
    ) -> Result<Option<TypeScriptExplicitNameRoutes<'a>>, AdapterError> {
        cancellation.check()?;
        let mut statements = self
            .routes
            .iter()
            .filter_map(|row| Some((row.named_export?, row.module)));
        let mut star_modules = self
            .routes
            .iter()
            .filter(|r| r.import.is_none() && r.named_export.is_none())
            .map(|r| r.module);
        let mut star_budget = *remaining_names;
        if (statements.clone().next().is_none() && star_modules.clone().next().is_none())
            || *remaining_names == 0
            || !charge(remaining_work, bytes.len().div_ceil(256))
        {
            return Ok(None);
        }
        let mut digest = blake3::Hasher::new();
        for chunk in bytes.chunks(4096) {
            cancellation.check()?;
            digest.update(chunk);
        }
        if ContentHash::from_bytes(*digest.finalize().as_bytes()) != self.source_hash {
            return Ok(None);
        }
        let Ok(source) = std::str::from_utf8(bytes) else {
            return Ok(None);
        };
        let Some(tree) = parse(source.as_bytes(), remaining_work, cancellation)? else {
            return Ok(None);
        };
        let root = tree.root_node();
        if root.kind() != "program"
            || root.end_byte() != source.len()
            || root.has_error()
            || root.is_missing()
        {
            return Ok(None);
        }
        let Some(preamble) = bytes.get(..root.start_byte()) else {
            return Ok(None);
        };
        if !preamble
            .strip_prefix(b"\xef\xbb\xbf")
            .unwrap_or(preamble)
            .iter()
            .all(u8::is_ascii_whitespace)
        {
            return Ok(None);
        }
        let mut census = TypeScriptExplicitNameRoutes {
            named: Vec::new(),
            has_default: false,
            has_star: false,
            stars: Some(Vec::new()),
        };
        let mut cursor = root.walk();
        for statement in root.named_children(&mut cursor) {
            cancellation.check()?;
            if !charge(remaining_work, 1) {
                return Ok(None);
            }
            if statement.kind() != "export_statement" {
                continue;
            }
            let mut children = statement.walk();
            let mut direct = statement
                .children(&mut children)
                .filter(|row| !row.is_extra());
            if direct.next().is_none_or(|token| token.kind() != "export") {
                return Ok(None);
            }
            let Some(payload) = direct.next() else {
                return Ok(None);
            };
            match payload.kind() {
                "default"
                    if statement.child_by_field_name("value").is_some() && !census.has_default =>
                {
                    census.has_default = true;
                }
                "*" if statement.child_by_field_name("source").is_some() => {
                    census.has_star = true;
                    let module = star_modules.next();
                    let span_pair = (|| {
                        let literal = statement.child_by_field_name("source")?;
                        if !charge(&mut star_budget, 1)
                            || direct.next().is_none_or(|node| node.kind() != "from")
                            || direct.next() != Some(literal)
                            || direct.next().is_some_and(|node| node.kind() != ";")
                            || direct.next().is_some()
                        {
                            return None;
                        }
                        let written = source.get(literal.byte_range())?;
                        if Some(written.get(1..written.len().checked_sub(1)?)?) != module {
                            return None;
                        }
                        Some((
                            physical_span(statement, self.file)?,
                            physical_span(literal, self.file)?,
                        ))
                    })();
                    if let (Some(entries), Some(pair)) = (&mut census.stars, span_pair) {
                        entries
                            .try_reserve(1)
                            .map_err(|_| SinkError::AllocationFailed)?;
                        entries.push(pair);
                    } else {
                        census.stars = None;
                    }
                }
                "export_clause" => {
                    let (Some((span, module)), Some(literal)) =
                        (statements.next(), statement.child_by_field_name("source"))
                    else {
                        return Ok(None);
                    };
                    if physical_span(statement, span.file()) != Some(span)
                        || source
                            .get(literal.byte_range())
                            .and_then(|token| token.get(1..token.len().checked_sub(1)?))
                            != Some(module)
                    {
                        return Ok(None);
                    }
                    if !census.record_names(
                        payload,
                        source,
                        (span, module),
                        remaining_work,
                        remaining_names,
                        cancellation,
                    )? {
                        return Ok(None);
                    }
                }
                _ => return Ok(None),
            }
        }
        if star_modules.next().is_some() {
            census.stars = None;
        }
        if statements.next().is_some() || (census.named.is_empty() && !census.has_star) {
            return Ok(None);
        }
        census.named.sort_unstable_by_key(|row| row.public);
        cancellation.check()?;
        Ok(Some(census))
    }
}

fn parse(
    source: &[u8],
    remaining_work: &mut usize,
    cancellation: &Cancellation,
) -> Result<Option<tree_sitter::Tree>, AdapterError> {
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
        .map_err(|_| provider_failure("typescript-explicit-export-grammar"))?;
    let mut progress = |_: &tree_sitter::ParseState| {
        if cancellation.check().is_ok() && charge(remaining_work, 1) {
            ControlFlow::Continue(())
        } else {
            ControlFlow::Break(())
        }
    };
    let mut input = |offset, _: tree_sitter::Point| source.get(offset..).unwrap_or_default();
    let tree = parser.parse_with_options(
        &mut input,
        None,
        Some(ParseOptions::new().progress_callback(&mut progress)),
    );
    cancellation.check()?;
    Ok(tree)
}

fn charge(remaining: &mut usize, amount: usize) -> bool {
    let Some(left) = remaining.checked_sub(amount) else {
        *remaining = 0;
        return false;
    };
    *remaining = left;
    true
}

fn plain_names(node: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    if node.kind() != "export_specifier" {
        return None;
    }
    let name = node.child_by_field_name("name")?;
    let alias = node.child_by_field_name("alias");
    let mut cursor = node.walk();
    let mut fields = node.children(&mut cursor).filter(|row| !row.is_extra());
    if fields.next() != Some(name) {
        return None;
    }
    if let Some(alias) = alias
        && (fields.next().is_none_or(|token| token.kind() != "as") || fields.next() != Some(alias))
    {
        return None;
    }
    fields
        .next()
        .is_none()
        .then_some((name, alias.unwrap_or(name)))
}

fn written_name<'a>(source: &'a str, node: Node<'_>) -> Option<&'a str> {
    if node.kind() != "identifier" {
        return None;
    }
    let written = source.get(node.byte_range())?;
    let canonical = rootlight_adapter_sdk::canonical_ecmascript_identifier(written, 256)?;
    (written == canonical).then_some(written)
}

fn physical_span(node: Node<'_>, file: FileId) -> Option<SourceSpan> {
    SourceSpan::new(
        file,
        u64::try_from(node.start_byte()).ok()?,
        u64::try_from(node.end_byte()).ok()?,
    )
    .ok()
}
