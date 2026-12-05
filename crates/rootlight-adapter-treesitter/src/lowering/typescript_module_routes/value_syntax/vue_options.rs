//! Identifies a written option key that can supply an inline component member.

use super::*;

mod subclass;

pub use subclass::TypeScriptSubclassOptionFactory;

const OPTION_GROUPS: &[&[u8]] = &[b"props", b"methods", b"computed", b"data", b"watch"];
const ADDITIONAL_RECEIVERS: &[&[u8]] = &[b"extends", b"mixins", b"setup", b"inject", b"functional"];
const LATE_HOOKS: &[&[u8]] = &[
    b"created",
    b"beforeMount",
    b"mounted",
    b"beforeUpdate",
    b"updated",
    b"activated",
    b"deactivated",
    b"beforeDestroy",
    b"destroyed",
    b"render",
];

/// A member used through the receiver of an inline options callback.
pub struct TypeScriptOptionMember {
    /// The enclosing component construction or local function invocation.
    pub host: SourceSpan,
    /// The written constructor or function operand.
    pub operand: SourceSpan,
    /// Whether the options are supplied to a function rather than directly constructed.
    pub forwarded: bool,
    /// The exact base binding for a written option subclass invocation.
    pub subclass_receiver: Option<SourceSpan>,
    /// The written option object.
    pub options: SourceSpan,
    /// The callback containing the member use.
    pub callback: SourceSpan,
    /// The written declaration of the matching option key.
    pub key: SourceSpan,
}

impl TypeScriptValueSyntax {
    /// Finds the final direct initializer call forwarding the sole parameter.
    ///
    /// # Errors
    /// Returns cancellation while traversing the constructor body.
    pub fn vue_option_initializer(
        &self,
        declaration: SourceSpan,
        source: &[u8],
        work: &mut usize,
        cancellation: &Cancellation,
    ) -> Result<Option<SourceSpan>, AdapterError> {
        cancellation.check()?;
        let Some(function) = self
            .node(declaration)
            .filter(|node| node.kind() == "function_declaration")
        else {
            return Ok(None);
        };
        let Some(parameters) = function.child_by_field_name("parameters") else {
            return Ok(None);
        };
        let Some(parameter) = only_written_child(parameters).and_then(|param| {
            (param.kind() == "required_parameter")
                .then(|| param.child_by_field_name("pattern"))
                .flatten()
                .filter(|pattern| pattern.kind() == "identifier")
        }) else {
            return Ok(None);
        };
        let Some(body) = function.child_by_field_name("body") else {
            return Ok(None);
        };
        let mut tail = None;
        let mut cursor = body.walk();
        for row in body
            .named_children(&mut cursor)
            .filter(|node| !node.is_extra())
        {
            cancellation.check()?;
            if !charge(work, 1) || matches!(row.kind(), "return_statement" | "throw_statement") {
                return Ok(None);
            }
            tail = Some(row);
        }
        Ok((|| {
            let statement = tail.filter(|row| row.kind() == "expression_statement")?;
            let call = only_written_child(statement)?;
            if call.kind() != "call_expression"
                || has_token(call, "optional_chain")
                || has_token(call, "?.")
                || call.child_by_field_name("type_arguments").is_some()
            {
                return None;
            }
            let callee = call.child_by_field_name("function")?;
            let receiver = callee.child_by_field_name("object")?;
            let property = callee.child_by_field_name("property")?;
            let passed = only_written_child(call.child_by_field_name("arguments")?)?;
            if callee.kind() != "member_expression"
                || receiver.kind() != "this"
                || has_token(callee, "optional_chain")
                || has_token(callee, "?.")
                || source.get(property.byte_range())? != b"_init"
                || passed.kind() != "identifier"
                || source.get(passed.byte_range())? != source.get(parameter.byte_range())?
            {
                return None;
            }
            self.span(call)
        })())
    }

    /// Finds a local function that directly forwards its first parameter to a construction.
    ///
    /// The caller authenticates the construction and the matching function invocation.
    ///
    /// # Errors
    /// Returns cancellation before inspecting the written slots.
    pub fn forwarded_vue_option_function(
        &self,
        construction: SourceSpan,
        source: &[u8],
        cancellation: &Cancellation,
    ) -> Result<Option<SourceSpan>, AdapterError> {
        cancellation.check()?;
        Ok((|| {
            let construction = self.node(construction)?;
            let argument = only_written_child(construction.child_by_field_name("arguments")?)?;
            if construction.kind() != "new_expression" || argument.kind() != "identifier" {
                return None;
            }
            let parent = construction.parent()?;
            let value = if parent.kind() == "arguments" {
                let call = parent.parent()?;
                if call.kind() != "call_expression"
                    || call.child_by_field_name("arguments") != Some(parent)
                    || call.child_by_field_name("function")?.kind() != "identifier"
                    || has_token(call, "optional_chain")
                    || has_token(call, "?.")
                {
                    return None;
                }
                let mut cursor = parent.walk();
                if parent
                    .named_children(&mut cursor)
                    .find(|child| !child.is_extra())?
                    != construction
                {
                    return None;
                }
                call
            } else {
                construction
            };
            let statement = value.parent()?;
            let body = statement.parent()?;
            let function = body.parent()?;
            if !matches!(
                statement.kind(),
                "expression_statement" | "return_statement"
            ) || only_written_child(statement)? != value
                || only_written_child(body)? != statement
                || function.kind() != "function_declaration"
                || function.child_by_field_name("body") != Some(body)
                || has_token(function, "async")
            {
                return None;
            }
            let parameters = function.child_by_field_name("parameters")?;
            let mut cursor = parameters.walk();
            let first = parameters
                .named_children(&mut cursor)
                .find(|child| !child.is_extra())?;
            let parameter = first.child_by_field_name("pattern")?;
            if first.kind() != "required_parameter"
                || parameter.kind() != "identifier"
                || first.child_by_field_name("value").is_some()
                || source.get(parameter.byte_range())? != source.get(argument.byte_range())?
            {
                return None;
            }
            self.span(function)
        })())
    }

    /// Finds one unambiguous inline option key for a direct access on this.
    ///
    /// The caller checks whether the enclosing API supplies an instance receiver.
    ///
    /// # Errors
    /// Returns cancellation during the source and option scans.
    pub fn literal_option_member(
        &self,
        member: SourceSpan,
        source: &[u8],
        work: &mut usize,
        cancellation: &Cancellation,
    ) -> Result<Option<TypeScriptOptionMember>, AdapterError> {
        cancellation.check()?;
        let Some((access, property)) = (|| {
            let property = self.node(member)?;
            let access = property.parent()?;
            let receiver = access.child_by_field_name("object")?;
            (access.kind() == "member_expression"
                && !has_token(access, "?.")
                && !has_token(access, "optional_chain")
                && access.child_by_field_name("property") == Some(property)
                && property.kind() == "property_identifier"
                && receiver.kind() == "this")
                .then_some((access, property))
        })() else {
            return Ok(None);
        };
        let Some(name) = source
            .get(property.byte_range())
            .filter(|name| !matches!(name.first(), Some(b'$' | b'_')))
        else {
            return Ok(None);
        };
        let Some(callback) = receiver_callback(access, work, cancellation)? else {
            return Ok(None);
        };
        let Some((key, block)) = option_callback_block(callback) else {
            return Ok(None);
        };
        let Some(section) = option_key(key, source) else {
            return Ok(None);
        };
        let options = if let Some((group_key, settings)) = option_value_parent(block) {
            let Some(group) = option_key(group_key, source) else {
                return Ok(None);
            };
            if !matches!(group, b"watch" | b"computed" | b"methods") {
                return Ok(None);
            }
            settings
        } else {
            if !LATE_HOOKS.contains(&section) {
                return Ok(None);
            }
            block
        };
        let Some((host, operand, subclass)) = options_host(options, source) else {
            return Ok(None);
        };
        let Some(fields) = option_fields(options, source, work, cancellation)? else {
            return Ok(None);
        };
        let mut selected = None;
        for (field, (_, value)) in fields {
            if ADDITIONAL_RECEIVERS.contains(&field) {
                return Ok(None);
            }
            if !OPTION_GROUPS.contains(&field) || field == b"watch" {
                continue;
            }
            let object = if field == b"data" {
                single_data_object(value)
            } else {
                Some(value)
            };
            let Some(object) = object else {
                return Ok(None);
            };
            let Some(properties) = option_fields(object, source, work, cancellation)? else {
                return Ok(None);
            };
            if let Some((key, _)) = properties.get(name)
                && selected.replace(*key).is_some()
            {
                return Ok(None);
            }
        }
        let Some(key) = selected else {
            return Ok(None);
        };
        Ok((|| {
            Some(TypeScriptOptionMember {
                host: self.span(host)?,
                operand: self.span(operand)?,
                forwarded: host.kind() == "call_expression" && subclass.is_none(),
                subclass_receiver: subclass.and_then(|receiver| self.span(receiver)),
                options: self.span(options)?,
                callback: self.span(callback)?,
                key: self.span(key)?,
            })
        })())
    }
}

fn only_written_child(node: Node<'_>) -> Option<Node<'_>> {
    let mut cursor = node.walk();
    let mut children = node
        .named_children(&mut cursor)
        .filter(|child| !child.is_extra());
    let first = children.next()?;
    children.next().is_none().then_some(first)
}

fn receiver_callback<'tree>(
    mut expression: Node<'tree>,
    work: &mut usize,
    cancellation: &Cancellation,
) -> Result<Option<Node<'tree>>, AdapterError> {
    while let Some(parent) = expression.parent() {
        cancellation.check()?;
        if !charge(work, 1) {
            return Ok(None);
        }
        match parent.kind() {
            "method_definition" | "function_expression" => {
                return Ok(
                    (parent.child_by_field_name("body") == Some(expression)).then_some(parent)
                );
            }
            "function_declaration"
            | "generator_function"
            | "generator_function_declaration"
            | "class"
            | "class_declaration"
            | "class_static_block" => return Ok(None),
            _ => expression = parent,
        }
    }
    Ok(None)
}

fn option_callback_block(callback: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    if callback.kind() == "method_definition" {
        let options = callback.parent()?;
        return (options.kind() == "object")
            .then_some((callback.child_by_field_name("name")?, options));
    }
    option_value_parent(callback)
}

fn option_value_parent(value: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    let pair = value.parent()?;
    let object = pair.parent()?;
    (pair.kind() == "pair"
        && pair.child_by_field_name("value") == Some(value)
        && object.kind() == "object")
        .then_some((pair.child_by_field_name("key")?, object))
}

fn options_host<'tree>(
    object: Node<'tree>,
    source: &[u8],
) -> Option<(Node<'tree>, Node<'tree>, Option<Node<'tree>>)> {
    let args = object.parent()?;
    let host = args.parent()?;
    if args.kind() != "arguments"
        || host.child_by_field_name("arguments") != Some(args)
        || host.child_by_field_name("type_arguments").is_some()
        || has_token(host, "optional_chain")
        || has_token(host, "?.")
    {
        return None;
    }
    let mut cursor = args.walk();
    let mut written = args
        .named_children(&mut cursor)
        .filter(|child| !child.is_extra());
    if written.next() != Some(object) {
        return None;
    }
    let operand = match host.kind() {
        "new_expression" if written.next().is_none() => host.child_by_field_name("constructor")?,
        "call_expression" => host.child_by_field_name("function")?,
        _ => return None,
    };
    if operand.kind() == "identifier" {
        return Some((host, operand, None));
    }
    if host.kind() != "call_expression" || written.next().is_some() {
        return None;
    }
    let receiver = subclass::member_selector(operand, b"extend", source)?;
    (receiver.kind() == "identifier").then_some((host, operand, Some(receiver)))
}

fn option_key<'a>(node: Node<'_>, source: &'a [u8]) -> Option<&'a [u8]> {
    let bytes = source.get(node.byte_range())?;
    if bytes.contains(&b'\\') {
        return None;
    }
    let key = match (node.kind(), bytes) {
        ("property_identifier" | "shorthand_property_identifier", key) => key,
        ("string", [open, key @ .., close]) if open == close && matches!(open, b'"' | b'\'') => key,
        _ => return None,
    };
    (key != b"__proto__").then_some(key)
}

type VueOptionFields<'tree, 'src> = BTreeMap<&'src [u8], (Node<'tree>, Node<'tree>)>;

fn option_fields<'tree, 'src>(
    object: Node<'tree>,
    source: &'src [u8],
    work: &mut usize,
    cancellation: &Cancellation,
) -> Result<Option<VueOptionFields<'tree, 'src>>, AdapterError> {
    if object.kind() != "object" {
        return Ok(None);
    }
    let mut fields = BTreeMap::new();
    let mut cursor = object.walk();
    for field in object
        .named_children(&mut cursor)
        .filter(|child| !child.is_extra())
    {
        cancellation.check()?;
        if !charge(work, 1) {
            return Ok(None);
        }
        let selection = match field.kind() {
            "method_definition" if !has_token(field, "get") && !has_token(field, "set") => {
                field.child_by_field_name("name").map(|key| (key, field))
            }
            "pair" => field
                .child_by_field_name("key")
                .zip(field.child_by_field_name("value")),
            "shorthand_property_identifier" => Some((field, field)),
            _ => None,
        };
        let Some((key, value)) = selection else {
            return Ok(None);
        };
        let Some(spelling) = option_key(key, source) else {
            return Ok(None);
        };
        if fields.insert(spelling, (key, value)).is_some() {
            return Ok(None);
        }
    }
    Ok(Some(fields))
}

fn single_data_object(node: Node<'_>) -> Option<Node<'_>> {
    if node.kind() == "object" {
        return Some(node);
    }
    if !matches!(
        node.kind(),
        "method_definition" | "function_expression" | "arrow_function"
    ) {
        return None;
    }
    let body = node.child_by_field_name("body")?;
    if body.kind() == "object" {
        return Some(body);
    }
    let mut cursor = body.walk();
    let mut statements = body
        .named_children(&mut cursor)
        .filter(|child| !child.is_extra());
    let returned = statements.next()?;
    if returned.kind() != "return_statement" || statements.next().is_some() {
        return None;
    }
    let mut cursor = returned.walk();
    returned
        .named_children(&mut cursor)
        .find(|child| !child.is_extra())
        .filter(|value| value.kind() == "object")
}
