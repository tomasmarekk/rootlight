//! Source-only object type routes are decided before named-owner admission.

use std::collections::{HashMap, HashSet};

use rootlight_adapter_sdk::{ResourceKind, SinkError, canonical_ecmascript_identifier};
use tree_sitter::Node;

use super::{AdapterError, Cancellation, QueryCandidate, StructuralRole};

const MAX_ROLE_DEPTH: usize = 256;

#[derive(Clone, Copy)]
enum Legacy {
    Interface,
    Parameter,
    FunctionReturn,
    Variable,
    InterfaceField,
    ClassField,
    AliasField,
    Alias,
}

#[derive(Clone, Copy)]
enum Decision<'tree> {
    Legacy { family: Legacy, owner: Node<'tree> },
    Source,
    Pattern,
    Refused,
}

#[derive(Clone, Copy)]
struct Entry<'tree> {
    decision: Decision<'tree>,
    names_valid: bool,
    computed_owner: Option<Node<'tree>>,
    direct_legacy_method_body: bool,
}

pub(in crate::query_pack) enum Capture {
    Other,
    Refused,
    Candidate(QueryCandidate),
}

pub(in crate::query_pack) struct Cache<'tree> {
    entries: HashMap<usize, Entry<'tree>>,
    admitted_unions: HashMap<usize, bool>,
    maximum: usize,
}

impl<'tree> Cache<'tree> {
    pub(in crate::query_pack) fn new(maximum: usize) -> Self {
        Self {
            entries: HashMap::new(),
            admitted_unions: HashMap::new(),
            maximum,
        }
    }

    fn entry(
        &mut self,
        body: Node<'tree>,
        source: &[u8],
        cancellation: &Cancellation,
    ) -> Result<Entry<'tree>, AdapterError> {
        cancellation.check()?;
        if let Some(entry) = self.entries.get(&body.id()) {
            return Ok(*entry);
        }
        if self.entries.len() >= self.maximum {
            return Err(SinkError::StreamLimit {
                resource: ResourceKind::SyntaxNodes,
                observed: self.entries.len().saturating_add(1),
                limit: self.maximum,
            }
            .into());
        }
        let mut decision = classify(body, source, cancellation)?;
        if let Decision::Legacy {
            family: Legacy::Alias,
            owner,
        } = decision
            && let Some(union) = owner
                .child_by_field_name("value")
                .filter(|value| value.kind() == "union_type")
        {
            let admitted = if let Some(&admitted) = self.admitted_unions.get(&union.id()) {
                admitted
            } else {
                let admitted = clean_union_literals(union, source, self.maximum, cancellation)?;
                self.admitted_unions
                    .try_reserve(1)
                    .map_err(|_| SinkError::AllocationFailed)?;
                self.admitted_unions.insert(union.id(), admitted);
                admitted
            };
            if admitted {
                decision = Decision::Source;
            }
        }
        let names_valid = if matches!(decision, Decision::Source | Decision::Pattern) {
            unique_names(body, source, self.maximum, cancellation)?
        } else {
            false
        };
        let computed_owner = if matches!(decision, Decision::Legacy { .. })
            && has_computed_member(body, source, self.maximum, cancellation)?
        {
            computed_named_owner(body, source, cancellation)?
        } else {
            None
        };
        let direct_legacy_method_body = if let Decision::Legacy { family, .. } = decision
            && computed_owner.is_none()
        {
            has_direct_legacy_method_body(family, body, source, self.maximum, cancellation)?
        } else {
            false
        };
        let entry = Entry {
            decision,
            names_valid,
            computed_owner,
            direct_legacy_method_body,
        };
        self.entries
            .try_reserve(1)
            .map_err(|_| SinkError::AllocationFailed)?;
        cancellation.check()?;
        self.entries.insert(body.id(), entry);
        Ok(entry)
    }

    pub(in crate::query_pack) fn owner_candidate(
        &mut self,
        node: Node<'tree>,
        role: StructuralRole,
        source: &[u8],
        cancellation: &Cancellation,
    ) -> Result<Option<QueryCandidate>, AdapterError> {
        if role == StructuralRole::Definition
            && let Some((opening, syntax)) = named_method_parameters(node, source)
        {
            return Ok(Some(QueryCandidate {
                start: opening.start_byte(),
                end: opening.end_byte(),
                role: StructuralRole::Signature,
                syntax,
                required: true,
                native_depth: super::super::native_depth(opening, cancellation)?,
            }));
        }
        if !matches!(node.kind(), "object_type" | "interface_body")
            || role != StructuralRole::Signature
        {
            return Ok(None);
        }
        let Some(owner) = self.entry(node, source, cancellation)?.computed_owner else {
            return Ok(None);
        };
        Ok(Some(QueryCandidate {
            start: owner.start_byte(),
            end: owner.end_byte(),
            role: StructuralRole::Signature,
            syntax: "typescript.computed_type_owner",
            required: true,
            native_depth: super::super::native_depth(owner, cancellation)?,
        }))
    }

    pub(in crate::query_pack) fn capture(
        &mut self,
        node: Node<'tree>,
        role: StructuralRole,
        source: &[u8],
        cancellation: &Cancellation,
    ) -> Result<Capture, AdapterError> {
        if node.kind() == "method_signature" && role == StructuralRole::Signature {
            let Some(body) = node
                .parent()
                .filter(|parent| parent.kind() == "object_type")
            else {
                return Ok(Capture::Refused);
            };
            if !written_named_method(node, source) {
                return Ok(Capture::Refused);
            }
            let entry = self.entry(body, source, cancellation)?;
            if !matches!(entry.decision, Decision::Source) && !entry.direct_legacy_method_body {
                return Ok(Capture::Refused);
            }
            return Ok(Capture::Candidate(QueryCandidate {
                start: node.start_byte(),
                end: node.end_byte(),
                role,
                syntax: "typescript.source_shape_method_owner",
                required: true,
                native_depth: super::super::native_depth(node, cancellation)?,
            }));
        }
        let property = if node.kind() == "property_signature" && role == StructuralRole::Declaration
        {
            Some(node)
        } else if matches!(role, StructuralRole::Definition | StructuralRole::Reference)
            && matches!(
                node.kind(),
                "property_identifier" | "string" | "computed_property_name"
            )
        {
            node.parent().filter(|parent| {
                parent.kind() == "property_signature"
                    && parent.child_by_field_name("name") == Some(node)
            })
        } else {
            None
        };
        let body = if matches!(node.kind(), "object_type" | "interface_body")
            && role == StructuralRole::Signature
        {
            node
        } else if let Some(property) = property {
            let Some(body) = property
                .parent()
                .filter(|parent| matches!(parent.kind(), "object_type" | "interface_body"))
            else {
                return Ok(Capture::Other);
            };
            body
        } else {
            return Ok(Capture::Other);
        };
        let entry = self.entry(body, source, cancellation)?;
        if let Some(property) = property
            && let Some(name) = property.child_by_field_name("name")
            && name.kind() == "computed_property_name"
        {
            if !clean(property, source)
                || !computed_name(name, source, body.kind() == "interface_body", cancellation)?
                || !(entry.computed_owner.is_some()
                    || matches!(entry.decision, Decision::Source | Decision::Pattern))
            {
                return Ok(Capture::Refused);
            }
            return Ok(Capture::Candidate(QueryCandidate {
                start: node.start_byte(),
                end: node.end_byte(),
                role,
                syntax: "typescript.computed_source_field",
                required: true,
                native_depth: super::super::native_depth(node, cancellation)?,
            }));
        }
        let syntax = match entry.decision {
            Decision::Legacy { family, owner } => {
                if role == StructuralRole::Signature {
                    let syntax = if entry.direct_legacy_method_body {
                        "typescript.source_type_shape"
                    } else if entry.computed_owner.is_some() {
                        "typescript.computed_type_body"
                    } else {
                        return Ok(Capture::Refused);
                    };
                    return Ok(Capture::Candidate(QueryCandidate {
                        start: node.start_byte(),
                        end: node.end_byte(),
                        role,
                        syntax,
                        required: true,
                        native_depth: super::super::native_depth(node, cancellation)?,
                    }));
                }
                if role == StructuralRole::Reference {
                    return Ok(Capture::Other);
                }
                let Some(property) = property else {
                    return Ok(Capture::Refused);
                };
                if owner.start_byte() > property.start_byte()
                    || owner.end_byte() < property.end_byte()
                    || !legacy_accepts(family, property, source, cancellation)?
                {
                    return Ok(Capture::Refused);
                }
                if role == StructuralRole::Declaration {
                    "typescript.field"
                } else {
                    match family {
                        Legacy::Interface if node.kind() == "string" => {
                            "typescript.interface_property.string"
                        }
                        Legacy::Interface => "typescript.property_identifier",
                        Legacy::Parameter => "typescript.parameter_field.property_identifier",
                        Legacy::FunctionReturn => {
                            "typescript.function_return_field.property_identifier"
                        }
                        Legacy::Variable => "typescript.variable_field.property_identifier",
                        Legacy::InterfaceField => "typescript.interface_field.property_identifier",
                        Legacy::ClassField => "typescript.class_field.property_identifier",
                        Legacy::AliasField => "typescript.alias_field.property_identifier",
                        Legacy::Alias => "typescript.type_alias.property_identifier",
                    }
                }
            }
            Decision::Source | Decision::Pattern => match role {
                StructuralRole::Signature => {
                    if matches!(entry.decision, Decision::Pattern) {
                        "typescript.pattern_type_shape"
                    } else {
                        "typescript.source_type_shape"
                    }
                }
                StructuralRole::Declaration => "typescript.source_shape_field",
                StructuralRole::Definition | StructuralRole::Reference => {
                    if role == StructuralRole::Definition && !entry.names_valid {
                        return Ok(Capture::Refused);
                    }
                    if node.kind() == "string" {
                        "typescript.source_shape.string"
                    } else {
                        "typescript.source_shape.property_identifier"
                    }
                }
                _ => return Ok(Capture::Other),
            },
            Decision::Refused => {
                return Ok(if role == StructuralRole::Reference {
                    Capture::Other
                } else {
                    Capture::Refused
                });
            }
        };
        Ok(Capture::Candidate(QueryCandidate {
            start: node.start_byte(),
            end: node.end_byte(),
            role,
            syntax,
            required: matches!(entry.decision, Decision::Source | Decision::Pattern)
                && role != StructuralRole::Reference,
            native_depth: if matches!(entry.decision, Decision::Source | Decision::Pattern) {
                super::super::native_depth(node, cancellation)?
            } else {
                0
            },
        }))
    }
}

fn computed_name(
    name: Node<'_>,
    source: &[u8],
    qualified: bool,
    cancellation: &Cancellation,
) -> Result<bool, AdapterError> {
    cancellation.check()?;
    if name.kind() != "computed_property_name" || !clean(name, source) {
        return Ok(false);
    }
    let mut expression = None;
    for child in name.named_children(&mut name.walk()) {
        cancellation.check()?;
        if expression.replace(child).is_some() {
            return Ok(false);
        }
    }
    let Some(expression) = expression else {
        return Ok(false);
    };
    Ok(name.child(0).is_some_and(|node| node.kind() == "[")
        && name
            .child(u32::try_from(name.child_count().saturating_sub(1)).unwrap_or(u32::MAX))
            .is_some_and(|node| node.kind() == "]")
        && match expression.kind() {
            "identifier" => plain_key_part(expression, source, cancellation)?,
            "member_expression" if qualified && expression.named_child_count() == 2 => {
                let left = expression
                    .child_by_field_name("object")
                    .filter(|node| node.kind() == "identifier");
                let right = expression
                    .child_by_field_name("property")
                    .filter(|node| node.kind() == "property_identifier");
                let (Some(left), Some(right)) = (left, right) else {
                    return Ok(false);
                };
                source
                    .get(left.end_byte()..right.start_byte())
                    .is_some_and(|bytes| bytes.trim_ascii() == b".")
                    && plain_key_part(left, source, cancellation)?
                    && plain_key_part(right, source, cancellation)?
            }
            _ => false,
        })
}

fn plain_key_part(
    node: Node<'_>,
    source: &[u8],
    cancellation: &Cancellation,
) -> Result<bool, AdapterError> {
    let Some(raw) = source.get(node.byte_range()) else {
        return Ok(false);
    };
    for chunk in raw.chunks(256) {
        cancellation.check()?;
        if chunk.contains(&b'\\') {
            return Ok(false);
        }
    }
    Ok(std::str::from_utf8(raw)
        .ok()
        .and_then(|text| canonical_ecmascript_identifier(text, text.len()))
        .is_some())
}

fn has_computed_member(
    body: Node<'_>,
    source: &[u8],
    maximum: usize,
    cancellation: &Cancellation,
) -> Result<bool, AdapterError> {
    if !matches!(body.kind(), "object_type" | "interface_body") || !clean(body, source) {
        return Ok(false);
    }
    let mut found = false;
    for (index, property) in body.named_children(&mut body.walk()).enumerate() {
        cancellation.check()?;
        if index >= maximum {
            return Ok(false);
        }
        if property.kind() == "property_signature"
            && clean(property, source)
            && let Some(name) = property.child_by_field_name("name")
            && computed_name(name, source, body.kind() == "interface_body", cancellation)?
        {
            found = true;
        }
    }
    Ok(found)
}

pub(in crate::query_pack) fn computed_named_owner<'tree>(
    body: Node<'tree>,
    source: &[u8],
    cancellation: &Cancellation,
) -> Result<Option<Node<'tree>>, AdapterError> {
    if body.kind() == "interface_body" && clean(body, source) {
        return Ok(body.parent().filter(|owner| {
            owner.kind() == "interface_declaration"
                && clean(*owner, source)
                && owner.child_by_field_name("body") == Some(body)
        }));
    }
    if body.kind() != "object_type" || !clean(body, source) {
        return Ok(None);
    }
    let mut value = body;
    let operator = body
        .parent()
        .map(|node| node.kind())
        .filter(|kind| matches!(*kind, "intersection_type" | "union_type"));
    for _ in 0..MAX_ROLE_DEPTH {
        cancellation.check()?;
        let Some(parent) = value.parent() else {
            return Ok(None);
        };
        if !clean(parent, source) {
            return Ok(None);
        }
        if Some(parent.kind()) == operator {
            value = parent;
            continue;
        }
        if parent.kind() == "type_alias_declaration"
            && parent.child_by_field_name("value") == Some(value)
        {
            return Ok(Some(parent));
        }
        if let Some((annotation, owner)) = annotation_owner(value)
            && matches!(owner.kind(), "function_declaration" | "function_signature")
            && owner.child_by_field_name("return_type") == Some(annotation)
            && clean(owner, source)
        {
            return Ok(Some(owner));
        }
        return Ok(None);
    }
    Ok(None)
}

pub(in crate::query_pack) fn computed_key_site(
    node: Node<'_>,
    source: &[u8],
    cancellation: &Cancellation,
) -> Result<bool, AdapterError> {
    let Some(name) = node
        .parent()
        .filter(|parent| parent.kind() == "computed_property_name")
    else {
        return Ok(false);
    };
    let Some(property) = name.parent().filter(|parent| {
        parent.kind() == "property_signature" && parent.child_by_field_name("name") == Some(name)
    }) else {
        return Ok(false);
    };
    let Some(body) = property
        .parent()
        .filter(|parent| parent.kind() == "object_type")
    else {
        return Ok(false);
    };
    if !clean(property, source) || !computed_name(name, source, false, cancellation)? {
        return Ok(false);
    }
    Ok(match classify(body, source, cancellation)? {
        Decision::Source | Decision::Pattern => true,
        Decision::Legacy { .. } => computed_named_owner(body, source, cancellation)?.is_some(),
        Decision::Refused => false,
    })
}

fn legacy_accepts(
    family: Legacy,
    property: Node<'_>,
    source: &[u8],
    cancellation: &Cancellation,
) -> Result<bool, AdapterError> {
    match family {
        Legacy::Interface => Ok(property
            .parent()
            .and_then(|body| body.parent())
            .is_some_and(|owner| !owner.has_error() && !owner.is_missing())),
        Legacy::Parameter => {
            super::typescript_parameter_field_property(property, source, cancellation)
        }
        Legacy::FunctionReturn => {
            super::typescript_function_return_field_property(property, source, cancellation)
        }
        Legacy::Variable => {
            super::typescript_variable_field_property(property, source, cancellation)
        }
        Legacy::InterfaceField => {
            super::typescript_interface_field_property(property, source, cancellation)
        }
        Legacy::ClassField => {
            super::typescript_class_field_property(property, source, cancellation)
        }
        Legacy::AliasField => {
            super::typescript_alias_field_property(property, source, cancellation)
        }
        Legacy::Alias => super::typescript_type_alias_property(property, source, cancellation),
    }
}

fn annotation_owner<'tree>(value: Node<'tree>) -> Option<(Node<'tree>, Node<'tree>)> {
    let annotation = value.parent().filter(|node| {
        node.kind() == "type_annotation"
            && node
                .named_children(&mut node.walk())
                .filter(|n| n.kind() != "comment")
                .eq([value])
    })?;
    Some((annotation, annotation.parent()?))
}

fn nested_owner<'tree>(value: Node<'tree>) -> Option<(Legacy, Node<'tree>)> {
    let (annotation, field) = annotation_owner(value)?;
    if field.child_by_field_name("type") != Some(annotation) {
        return None;
    }
    let body = field.parent()?;
    let owner = body.parent()?;
    match (field.kind(), body.kind(), owner.kind()) {
        ("property_signature", "interface_body", "interface_declaration")
            if owner.child_by_field_name("body") == Some(body) =>
        {
            Some((Legacy::InterfaceField, owner))
        }
        ("public_field_definition", "class_body", "class_declaration")
            if owner.child_by_field_name("body") == Some(body) =>
        {
            Some((Legacy::ClassField, owner))
        }
        ("property_signature", "object_type", "type_alias_declaration")
            if owner.child_by_field_name("value") == Some(body) =>
        {
            Some((Legacy::AliasField, owner))
        }
        _ => None,
    }
}

fn legacy_envelope<'tree>(
    body: Node<'tree>,
    cancellation: &Cancellation,
) -> Result<Option<(Legacy, Node<'tree>)>, AdapterError> {
    if body.kind() == "interface_body" {
        return Ok(body
            .parent()
            .filter(|owner| {
                owner.kind() == "interface_declaration"
                    && owner.child_by_field_name("body") == Some(body)
            })
            .map(|owner| (Legacy::Interface, owner)));
    }
    let mut value = body;
    let operator = body
        .parent()
        .map(|p| p.kind())
        .filter(|kind| matches!(*kind, "intersection_type" | "union_type"));
    while let Some(parent) = value.parent().filter(|p| Some(p.kind()) == operator) {
        cancellation.check()?;
        value = parent;
    }
    if let Some(owner) = value.parent().filter(|p| {
        p.kind() == "type_alias_declaration" && p.child_by_field_name("value") == Some(value)
    }) {
        return Ok(Some((Legacy::Alias, owner)));
    }
    if let Some((annotation, owner)) = annotation_owner(value) {
        if matches!(owner.kind(), "function_declaration" | "function_signature")
            && owner.child_by_field_name("return_type") == Some(annotation)
        {
            return Ok(Some((Legacy::FunctionReturn, owner)));
        }
        if matches!(owner.kind(), "required_parameter" | "optional_parameter")
            && owner.child_by_field_name("type") == Some(annotation)
            && (value == body || value.kind() == "intersection_type")
            && let Some(callable) = owner
                .parent()
                .filter(|p| p.kind() == "formal_parameters")
                .and_then(|p| p.parent())
            && (matches!(
                callable.kind(),
                "function_declaration" | "function_signature"
            ) || (value == body
                && matches!(callable.kind(), "arrow_function" | "function_type"))
                || (value.kind() == "intersection_type" && callable.kind() == "method_definition"))
        {
            return Ok(Some((Legacy::Parameter, owner)));
        }
        if value == body
            && owner.kind() == "variable_declarator"
            && owner.child_by_field_name("type") == Some(annotation)
        {
            return Ok(Some((Legacy::Variable, owner)));
        }
    }
    if (value == body || value.kind() == "union_type")
        && let Some((family, owner)) = nested_owner(value)
        && (value == body || matches!(family, Legacy::InterfaceField))
    {
        return Ok(Some((family, owner)));
    }
    if let Some(array) = body
        .parent()
        .filter(|p| p.kind() == "array_type" && p.named_child(0) == Some(body))
    {
        if let Some((annotation, owner)) = annotation_owner(array)
            && owner.kind() == "variable_declarator"
            && owner.child_by_field_name("type") == Some(annotation)
        {
            return Ok(Some((Legacy::Variable, owner)));
        }
        if let Some((Legacy::InterfaceField, owner)) = nested_owner(array) {
            return Ok(Some((Legacy::InterfaceField, owner)));
        }
    }
    if let Some(function) = body.parent().filter(|p| {
        p.kind() == "function_type" && p.child_by_field_name("return_type") == Some(body)
    }) {
        if let Some(alias) = function.parent().filter(|p| {
            p.kind() == "type_alias_declaration" && p.child_by_field_name("value") == Some(function)
        }) {
            return Ok(Some((Legacy::Alias, alias)));
        }
        if let Some((Legacy::InterfaceField, owner)) = nested_owner(function) {
            return Ok(Some((Legacy::InterfaceField, owner)));
        }
    }
    Ok(None)
}

fn clean(node: Node<'_>, source: &[u8]) -> bool {
    !node.is_error()
        && !node.is_missing()
        && !node.has_error()
        && node.start_byte() < node.end_byte()
        && source.get(node.byte_range()).is_some()
}

fn written_object_type(body: Node<'_>, source: &[u8]) -> bool {
    body.kind() == "object_type"
        && clean(body, source)
        && body
            .child(0)
            .is_some_and(|n| n.kind() == "{" && !n.is_missing())
        && u32::try_from(body.child_count().saturating_sub(1))
            .ok()
            .and_then(|index| body.child(index))
            .is_some_and(|n| n.kind() == "}" && !n.is_missing())
}

fn written_named_method(node: Node<'_>, source: &[u8]) -> bool {
    node.kind() == "method_signature"
        && clean(node, source)
        && node.child_by_field_name("name").is_some_and(|name| {
            matches!(name.kind(), "property_identifier" | "identifier") && clean(name, source)
        })
}

/// Marks the opening parenthesis so the independent name Definition keeps its usual parent.
fn named_method_parameters<'tree>(
    name: Node<'tree>,
    source: &[u8],
) -> Option<(Node<'tree>, &'static str)> {
    if name.kind() != "property_identifier" {
        return None;
    }
    let method = name.parent()?;
    if method.child_by_field_name("name") != Some(name) || !written_named_method(method, source) {
        return None;
    }
    let body = method.parent()?;
    let owner = body.parent()?;
    let (field, syntax) = match (body.kind(), owner.kind()) {
        ("interface_body", "interface_declaration") => {
            ("body", "typescript.named_interface_method")
        }
        ("object_type", "type_alias_declaration") => ("value", "typescript.named_alias_method"),
        _ => return None,
    };
    if owner.child_by_field_name(field) != Some(body)
        || !clean(owner, source)
        || !owner
            .child_by_field_name("name")
            .is_some_and(|name| name.kind() == "type_identifier" && clean(name, source))
    {
        return None;
    }
    let parameters = method.child_by_field_name("parameters")?;
    let opening = parameters.child(0)?;
    (parameters.kind() == "formal_parameters" && opening.kind() == "(" && !opening.is_missing())
        .then_some((opening, syntax))
}

fn has_direct_legacy_method_body(
    family: Legacy,
    body: Node<'_>,
    source: &[u8],
    maximum: usize,
    cancellation: &Cancellation,
) -> Result<bool, AdapterError> {
    if !matches!(family, Legacy::Variable | Legacy::InterfaceField)
        || !written_object_type(body, source)
    {
        return Ok(false);
    }
    let Some((annotation, written_owner)) = annotation_owner(body) else {
        return Ok(false);
    };
    let name_kind = match family {
        Legacy::Variable if written_owner.kind() == "variable_declarator" => "identifier",
        Legacy::InterfaceField if written_owner.kind() == "property_signature" => {
            "property_identifier"
        }
        _ => return Ok(false),
    };
    if written_owner.child_by_field_name("type") != Some(annotation)
        || !clean(written_owner, source)
        || !written_owner
            .child_by_field_name("name")
            .is_some_and(|name| name.kind() == name_kind && clean(name, source))
    {
        return Ok(false);
    }
    // The literal certifies direct methods. Its ordinary properties keep the legacy route.
    for (index, member) in body.named_children(&mut body.walk()).enumerate() {
        cancellation.check()?;
        if index >= maximum {
            return Ok(false);
        }
        if written_named_method(member, source) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn classify<'tree>(
    body: Node<'tree>,
    source: &[u8],
    cancellation: &Cancellation,
) -> Result<Decision<'tree>, AdapterError> {
    if let Some((family, owner)) = legacy_envelope(body, cancellation)? {
        return Ok(Decision::Legacy { family, owner });
    }
    if !written_object_type(body, source) {
        return Ok(Decision::Refused);
    }
    let mut current = body;
    let mut pattern = false;
    for _ in 0..MAX_ROLE_DEPTH {
        cancellation.check()?;
        let Some(parent) = current.parent() else {
            return Ok(Decision::Refused);
        };
        if !clean(parent, source) {
            return Ok(Decision::Refused);
        }
        let admitted = || {
            if pattern {
                Decision::Pattern
            } else {
                Decision::Source
            }
        };
        match parent.kind() {
            "union_type" | "intersection_type" | "tuple_type" => {}
            "conditional_type" => {
                if !["left", "right", "consequence", "alternative"]
                    .into_iter()
                    .any(|field| parent.child_by_field_name(field) == Some(current))
                {
                    return Ok(Decision::Refused);
                }
                pattern |= parent.child_by_field_name("right") == Some(current);
            }
            "lookup_type"
                if parent
                    .named_children(&mut parent.walk())
                    .find(|node| node.kind() != "comment")
                    == Some(current) => {}
            "array_type" if parent.named_child(0) == Some(current) => {}
            "type_arguments" => {}
            "generic_type" if parent.child_by_field_name("type_arguments") == Some(current) => {}
            "call_expression" | "new_expression"
                if current.kind() == "type_arguments"
                    && parent.child_by_field_name("type_arguments") == Some(current) =>
            {
                return Ok(admitted());
            }
            "as_expression"
                if parent
                    .named_children(&mut parent.walk())
                    .filter(|node| node.kind() != "comment")
                    .last()
                    == Some(current) =>
            {
                return Ok(admitted());
            }
            "type_alias_declaration" if parent.child_by_field_name("value") == Some(current) => {
                return Ok(admitted());
            }
            "type_annotation" => {
                if !parent
                    .named_children(&mut parent.walk())
                    .filter(|n| n.kind() != "comment")
                    .eq([current])
                {
                    return Ok(Decision::Refused);
                }
            }
            "property_signature" | "public_field_definition" | "index_signature"
                if parent.child_by_field_name("type") == Some(current) => {}
            "object_type" if matches!(current.kind(), "property_signature" | "index_signature") => {
            }
            "interface_body" if current.kind() == "property_signature" => return Ok(admitted()),
            "class_body" if current.kind() == "public_field_definition" => return Ok(admitted()),
            "function_type"
                if parent.child_by_field_name("return_type") == Some(current)
                    || parent.child_by_field_name("parameters") == Some(current) => {}
            "required_parameter" | "optional_parameter"
                if parent.child_by_field_name("type") == Some(current) =>
            {
                if parent
                    .parent()
                    .and_then(|p| p.parent())
                    .is_some_and(|p| p.kind() == "function_type")
                {
                    current = parent;
                    continue;
                }
                return Ok(admitted());
            }
            "formal_parameters"
                if matches!(current.kind(), "required_parameter" | "optional_parameter") => {}
            "variable_declarator" if parent.child_by_field_name("type") == Some(current) => {
                return Ok(admitted());
            }
            "arrow_function"
            | "function_declaration"
            | "function_signature"
            | "function_expression"
            | "generator_function"
            | "generator_function_declaration"
            | "method_definition"
            | "method_signature"
                if parent.child_by_field_name("return_type") == Some(current) =>
            {
                return Ok(admitted());
            }
            _ => return Ok(Decision::Refused),
        }
        current = parent;
    }
    Ok(Decision::Refused)
}

fn decoded_name<'a>(name: Node<'_>, source: &'a [u8]) -> Option<&'a [u8]> {
    let raw = source.get(name.byte_range())?;
    if raw.contains(&b'\\') {
        return None;
    }
    if name.kind() == "property_identifier" {
        let text = std::str::from_utf8(raw).ok()?;
        canonical_ecmascript_identifier(text, text.len())?;
        Some(raw)
    } else if name.kind() == "string"
        && raw.len() >= 2
        && matches!(raw[0], b'\'' | b'"')
        && raw.last() == raw.first()
    {
        let key = raw.get(1..raw.len() - 1)?;
        (!key.is_empty()
            && !key.iter().any(|b| *b < 0x20 || *b == 0x7f)
            && std::str::from_utf8(key).is_ok())
        .then_some(key)
    } else {
        None
    }
}

// A whole direct union shares one admission decision. A refused sibling keeps the
// existing named-owner route and its duplicate or escaped-name diagnostics.
fn clean_union_literals(
    union: Node<'_>,
    source: &[u8],
    maximum: usize,
    cancellation: &Cancellation,
) -> Result<bool, AdapterError> {
    if !clean(union, source) {
        return Ok(false);
    }
    let mut remaining = maximum;
    let mut pending = Vec::new();
    pending
        .try_reserve(1)
        .map_err(|_| SinkError::AllocationFailed)?;
    pending.push(union);
    while let Some(node) = pending.pop() {
        cancellation.check()?;
        match node.kind() {
            "union_type" => {
                let count = node.named_child_count();
                let Some(budget) = remaining.checked_sub(count) else {
                    return Ok(false);
                };
                remaining = budget;
                pending
                    .try_reserve(count)
                    .map_err(|_| SinkError::AllocationFailed)?;
                pending.extend(node.named_children(&mut node.walk()));
            }
            "object_type" => {
                let count = node.named_child_count();
                let Some(budget) = remaining.checked_sub(count) else {
                    return Ok(false);
                };
                remaining = budget;
                if !written_object_type(node, source)
                    || !unique_names(node, source, count, cancellation)?
                {
                    return Ok(false);
                }
            }
            _ => {}
        }
    }
    Ok(true)
}

fn unique_names(
    body: Node<'_>,
    source: &[u8],
    maximum: usize,
    cancellation: &Cancellation,
) -> Result<bool, AdapterError> {
    let mut names = HashSet::new();
    for (index, property) in body.named_children(&mut body.walk()).enumerate() {
        cancellation.check()?;
        if index >= maximum {
            return Ok(false);
        }
        if property.kind() != "property_signature" {
            continue;
        }
        let Some(name) = property.child_by_field_name("name") else {
            return Ok(false);
        };
        let Some(name) = decoded_name(name, source) else {
            return Ok(false);
        };
        names
            .try_reserve(1)
            .map_err(|_| SinkError::AllocationFailed)?;
        if !names.insert(name) {
            return Ok(false);
        }
    }
    Ok(true)
}
