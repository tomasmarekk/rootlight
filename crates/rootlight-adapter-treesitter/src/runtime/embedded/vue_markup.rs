//! Physical markup in a template whose literal and native HTML parse are admitted.

use std::ops::Range;

use tree_sitter::{Node, Tree};

use super::vue_template::NativeVueLoopBindings;
use super::vue_v_for::ScopeError;

/// Written markup and supported lexical bindings from one admitted literal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeVueTemplateStructure {
    /// Exact template body in original host bytes.
    pub body: Range<usize>,
    /// Written elements in physical preorder.
    pub elements: Vec<NativeVueMarkupElement>,
    /// Independently proved loop scopes in the same template.
    pub loops: Vec<NativeVueLoopBindings>,
}

/// Exact written element and immediately owned attribute geometry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeVueMarkupElement {
    /// Full native element in physical host bytes.
    pub element: Range<usize>,
    /// Exact spelling of the opening tag name.
    pub tag: Range<usize>,
    /// Physical attributes in written order.
    pub attributes: Vec<NativeVueMarkupAttribute>,
}

/// Exact written attribute and name token, before Vue directive interpretation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeVueMarkupAttribute {
    /// Whole attribute in physical host bytes.
    pub attribute: Range<usize>,
    /// Exact written attribute name, including any directive prefix.
    pub name: Range<usize>,
}

pub(super) fn written_markup(
    tree: &Tree,
    body: &Range<usize>,
    work: usize,
    sites: usize,
    cancelled: impl FnMut() -> bool,
) -> Result<Vec<NativeVueMarkupElement>, ScopeError> {
    let mut quota = Quota {
        work,
        sites,
        cancelled,
    };
    let root = tree.root_node();
    if root.kind() != "document" || root.has_error() || !encloses(body, &root.byte_range()) {
        return Err(ScopeError::Geometry);
    }
    let mut elements = Vec::new();
    let mut cursor = root.walk();
    loop {
        quota.step()?;
        let node = cursor.node();
        if matches!(node.kind(), "element" | "script_element" | "style_element") {
            let element = element(node, &mut quota)?;
            if !encloses(body, &element.element) {
                return Err(ScopeError::Geometry);
            }
            elements
                .try_reserve(1)
                .map_err(|_| ScopeError::Allocation)?;
            elements.push(element);
        }
        if cursor.goto_first_child() {
            continue;
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() || cursor.node() == root {
                return Ok(elements);
            }
            quota.step()?;
        }
    }
}

fn element(
    node: Node<'_>,
    quota: &mut Quota<impl FnMut() -> bool>,
) -> Result<NativeVueMarkupElement, ScopeError> {
    quota.site()?;
    let element = node.byte_range();
    let opening = node.named_child(0).ok_or(ScopeError::Geometry)?;
    let open = opening.byte_range();
    if !matches!(opening.kind(), "start_tag" | "self_closing_tag")
        || open.start != element.start
        || !encloses(&element, &open)
    {
        return Err(ScopeError::Geometry);
    }
    let tag = named_span(opening, "tag_name")?;
    let mut attributes = Vec::new();
    let mut children = opening.walk();
    let mut after = tag.end;
    for attribute in opening.named_children(&mut children).skip(1) {
        quota.step()?;
        if attribute.kind() != "attribute" {
            return Err(ScopeError::Geometry);
        }
        let span = attribute.byte_range();
        if span.start < after || !encloses(&open, &span) {
            return Err(ScopeError::Geometry);
        }
        after = span.end;
        quota.site()?;
        attributes
            .try_reserve(1)
            .map_err(|_| ScopeError::Allocation)?;
        attributes.push(NativeVueMarkupAttribute {
            attribute: span,
            name: named_span(attribute, "attribute_name")?,
        });
    }
    Ok(NativeVueMarkupElement {
        element,
        tag,
        attributes,
    })
}

fn named_span(node: Node<'_>, kind: &str) -> Result<Range<usize>, ScopeError> {
    let child = node.named_child(0).ok_or(ScopeError::Geometry)?;
    let span = child.byte_range();
    if child.kind() == kind && encloses(&node.byte_range(), &span) {
        Ok(span)
    } else {
        Err(ScopeError::Geometry)
    }
}

fn encloses(outer: &Range<usize>, inner: &Range<usize>) -> bool {
    outer.start <= inner.start && inner.start < inner.end && inner.end <= outer.end
}

struct Quota<F> {
    work: usize,
    sites: usize,
    cancelled: F,
}

impl<F: FnMut() -> bool> Quota<F> {
    fn step(&mut self) -> Result<(), ScopeError> {
        if (self.cancelled)() {
            return Err(ScopeError::Cancelled);
        }
        self.work = self.work.checked_sub(1).ok_or(ScopeError::WorkLimit)?;
        Ok(())
    }

    fn site(&mut self) -> Result<(), ScopeError> {
        self.sites = self.sites.checked_sub(1).ok_or(ScopeError::SiteLimit)?;
        Ok(())
    }
}
