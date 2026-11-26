//! Module bindings reconstructed from native grammar-field evidence.
//! Source-ordered metadata avoids rescanning whole files per import; absent or
//! unsupported literal evidence cannot fall back to guessed textual bindings.

use super::*;

pub(super) mod computed_keys;
pub(super) mod exports;
pub(super) mod lexical;
pub(super) mod references;
pub(super) mod scheduling;
pub(super) mod source_shapes;
mod string_literal;

fn identifier_effect_action(label: &str) -> Option<&str> {
    if matches!(
        label,
        "typescript.value_load_identifier.reference" | "javascript.value_load_identifier.reference"
    ) {
        return Some("read");
    }
    if matches!(
        label,
        "typescript.iteration_write_identifier.reference"
            | "javascript.iteration_write_identifier.reference"
    ) {
        return Some("write");
    }
    let tail = label
        .strip_prefix("javascript.unproved_identifier_")
        .or_else(|| label.strip_prefix("typescript.unproved_identifier_"))?
        .strip_suffix(".reference")?;
    let (operator, action) = tail.rsplit_once('_')?;
    if !matches!(
        operator,
        "assign"
            | "add"
            | "subtract"
            | "multiply"
            | "divide"
            | "remainder"
            | "exponent"
            | "shift_left"
            | "shift_right"
            | "shift_unsigned"
            | "bit_and"
            | "bit_xor"
            | "bit_or"
            | "logical_and"
            | "logical_or"
            | "nullish"
            | "prefix_increment"
            | "postfix_increment"
            | "prefix_decrement"
            | "postfix_decrement"
    ) {
        return None;
    }
    match action {
        "write" => Some(action),
        "read" if operator != "assign" => Some(action),
        _ => None,
    }
}

fn member_effect_action(label: &str) -> Option<&str> {
    if matches!(
        label,
        "typescript.iteration_write_member.reference"
            | "javascript.iteration_write_member.reference"
            | "typescript.iteration_write_element.reference"
            | "javascript.iteration_write_element.reference"
    ) {
        return Some("write");
    }

    if matches!(
        label,
        "typescript.value_load_member.reference"
            | "javascript.value_load_member.reference"
            | "typescript.value_load_element.reference"
            | "javascript.value_load_element.reference"
    ) {
        return Some("read");
    }
    let tail = label
        .strip_prefix("javascript.unproved_member_")
        .or_else(|| label.strip_prefix("typescript.unproved_member_"))?
        .strip_suffix(".reference")?;
    let (operator, action) = tail.rsplit_once('_')?;
    let operator = operator.strip_prefix("subscript_").unwrap_or(operator);
    if !matches!(
        operator,
        "assign"
            | "add"
            | "subtract"
            | "multiply"
            | "divide"
            | "remainder"
            | "exponent"
            | "shift_left"
            | "shift_right"
            | "shift_unsigned"
            | "bit_and"
            | "bit_xor"
            | "bit_or"
            | "prefix_increment"
            | "postfix_increment"
            | "prefix_decrement"
            | "postfix_decrement"
            | "delete"
    ) {
        return None;
    }
    match action {
        "write" => Some(action),
        "read" if !matches!(operator, "assign" | "delete") => Some(action),
        _ => None,
    }
}

#[cfg(test)]
#[test]
fn member_deletion_effect_is_write_only() {
    for language in ["javascript", "typescript"] {
        for access in ["member", "member_subscript"] {
            let write = format!("{language}.unproved_{access}_delete_write.reference");
            let read = format!("{language}.unproved_{access}_delete_read.reference");
            assert_eq!(member_effect_action(&write), Some("write"));
            assert_eq!(member_effect_action(&read), None);
        }
        let identifier = format!("{language}.unproved_identifier_delete_write.reference");
        assert_eq!(identifier_effect_action(&identifier), None);
    }
}

pub(super) fn lexical_effect(fact: &SyntaxFact, parent: &SyntaxFact) -> Option<OccurrenceRole> {
    let label = fact.syntax_kind().as_str();
    if fact.kind() != SyntaxFactKind::Occurrence
        || parent.kind() != SyntaxFactKind::Signature
        || fact.parent() != Some(parent.local_id())
        || !contains_span(parent.span(), fact.span())
    {
        return None;
    }
    let (language, effect) = label.split_once('.')?;
    let (parent_language, witness) = parent.syntax_kind().as_str().split_once('.')?;
    if label == "typescript.value_load_member.reference"
        && (parent_language, witness) == ("typescript", "value_consumption.signature")
    {
        return Some(OccurrenceRole::Read);
    }
    if language != parent_language
        || witness
            != if matches!(
                effect,
                "value_load_identifier.reference" | "iteration_write_identifier.reference"
            ) {
                "value_consumption.signature"
            } else {
                "identifier_effect.signature"
            }
    {
        return None;
    }
    match identifier_effect_action(label)? {
        "read" => Some(OccurrenceRole::Read),
        "write" => Some(OccurrenceRole::Write),
        _ => None,
    }
}

pub(super) fn unproved_source_effect(fact: &SyntaxFact) -> bool {
    let label = fact.syntax_kind().as_str();
    fact.kind() == SyntaxFactKind::Occurrence
        && (member_effect_action(label).is_some() || identifier_effect_action(label).is_some())
}

pub(super) fn unproved_invocation(fact: &SyntaxFact) -> bool {
    fact.kind() == SyntaxFactKind::Occurrence
        && matches!(
            fact.syntax_kind().as_str(),
            "javascript.unproved_constructor.call"
                | "typescript.unproved_constructor.call"
                | "typescript.direct_module_constructor.call"
                | "typescript.direct_module_function_constructor.call"
                | "typescript.direct_block_constructor.call"
                | "typescript.direct_block_function_constructor.call"
                | "javascript.unproved_invocation.call"
                | "typescript.unproved_invocation.call"
        )
}

pub(super) fn is_export_metadata(fact: &SyntaxFact) -> bool {
    is_default_export(fact)
        || (fact.kind() == SyntaxFactKind::Signature
            && (fact
                .syntax_kind()
                .as_str()
                .starts_with("typescript.export_")
                || fact
                    .syntax_kind()
                    .as_str()
                    .starts_with("javascript.export_")))
}

struct NativeImports<'a> {
    facts: BTreeMap<u64, Vec<&'a SyntaxFact>>,
}

pub(super) struct ParsedImport {
    pub(super) module: String,
    pub(super) bindings: Vec<ImportBinding>,
    pub(super) type_only: BTreeSet<String>,
    pub(super) reference_names: BTreeMap<SourceSpan, String>,
}

pub(super) fn collect_imports(
    facts: &[SyntaxFact],
    source: &[u8],
    maximum: usize,
    cancellation: &Cancellation,
) -> Result<BTreeMap<u64, ParsedImport>, AdapterError> {
    cancellation.check()?;
    let mut imports = BTreeMap::new();
    if !facts.iter().any(is_native_import) {
        return Ok(imports);
    }
    let metadata = NativeImports::new(facts, cancellation)?;
    for (index, fact) in facts.iter().enumerate() {
        check_periodically(index, cancellation)?;
        if is_native_import(fact)
            && let Some(import) = metadata.parse(fact.span(), source, maximum, cancellation)?
        {
            imports.insert(fact.local_id(), import);
        }
    }
    Ok(imports)
}

pub(super) fn is_native_import(fact: &SyntaxFact) -> bool {
    fact.kind() == SyntaxFactKind::Import
        && fact
            .syntax_kind()
            .as_str()
            .ends_with(".native_import.import")
}

pub(super) fn is_default_export(fact: &SyntaxFact) -> bool {
    fact.kind() == SyntaxFactKind::Signature
        && matches!(
            fact.syntax_kind().as_str(),
            "javascript.default_export_declaration.signature"
                | "typescript.default_export_declaration.signature"
                | "javascript.default_export_value.signature"
                | "typescript.default_export_value.signature"
                | "typescript.default_export_identifier.signature"
                | "typescript.default_export_object.signature"
                | "javascript.default_export_object.signature"
                | "typescript.default_export_arrow.signature"
                | "javascript.default_export_arrow.signature"
                | "typescript.default_export_expression.signature"
        )
}

pub(super) fn default_binding_kind(fact: &SyntaxFact) -> Option<EntityKind> {
    match fact.syntax_kind().as_str() {
        "typescript.default_export_arrow.signature"
        | "javascript.default_export_arrow.signature" => Some(EntityKind::Function),
        // The literal keeps its own structural identity at this operand span.
        "typescript.default_export_object.signature"
        | "javascript.default_export_object.signature"
        | "typescript.default_export_expression.signature" => Some(EntityKind::Export),
        _ => None,
    }
}

pub(super) fn typescript_default_binding<'a>(
    fact: &SyntaxFact,
    source: &'a [u8],
    maximum: usize,
) -> Option<std::borrow::Cow<'a, str>> {
    if fact.kind() != SyntaxFactKind::Signature
        || fact.syntax_kind().as_str() != "typescript.default_export_identifier.signature"
    {
        return None;
    }
    canonical_ecmascript_identifier(source_text(source, fact.span())?, maximum)
}

impl ParsedImport {
    pub(super) fn runtime_bindings(&self) -> impl Iterator<Item = &ImportBinding> {
        self.bindings.iter().filter(|binding| match binding {
            ImportBinding::Named { local, .. } | ImportBinding::Namespace { local } => {
                !self.type_only.contains(local)
            }
            ImportBinding::SideEffect | ImportBinding::Wildcard | ImportBinding::Dart(_) => true,
        })
    }
}

impl<'a> NativeImports<'a> {
    fn new(facts: &'a [SyntaxFact], cancellation: &Cancellation) -> Result<Self, AdapterError> {
        let mut selected = BTreeMap::<u64, Vec<&SyntaxFact>>::new();
        for (index, fact) in facts.iter().enumerate() {
            check_periodically(index, cancellation)?;
            if (fact.kind() == SyntaxFactKind::Signature
                && fact.syntax_kind().as_str().contains(".import_"))
                || structural_entity_kind(fact) == Some(EntityKind::Import)
            {
                selected
                    .entry(fact.span().start_byte())
                    .or_default()
                    .push(fact);
            }
        }
        Ok(Self { facts: selected })
    }

    fn within(&self, span: SourceSpan) -> impl Iterator<Item = &'a SyntaxFact> + '_ {
        self.facts
            .range(span.start_byte()..span.end_byte())
            .flat_map(|(_, facts)| facts.iter().copied())
            .filter(move |fact| contains_span(span, fact.span()))
    }

    fn parse(
        &self,
        span: SourceSpan,
        source: &[u8],
        maximum: usize,
        cancellation: &Cancellation,
    ) -> Result<Option<ParsedImport>, AdapterError> {
        let mut module = None;
        let mut bindings = Vec::new();
        let mut type_only = BTreeSet::new();
        let mut reference_names = BTreeMap::new();
        for (index, fact) in self.within(span).enumerate() {
            check_periodically(index, cancellation)?;
            let label = fact.syntax_kind().as_str();
            if label.ends_with(".type_import_binding.declaration") {
                let Some(name) = source_text(source, fact.span())
                    .and_then(|name| canonical_ecmascript_identifier(name, maximum))
                else {
                    return Ok(None);
                };
                type_only.insert(name.into_owned());
            } else if label.ends_with(".import_source.signature") {
                let Some(text) = source_text(source, fact.span()) else {
                    return Ok(None);
                };
                let Some(value) = string_literal::decode(text, cancellation)? else {
                    return Ok(None);
                };
                if module.replace(value).is_some() {
                    return Ok(None);
                }
            } else if label.ends_with(".import_default.signature")
                || label.ends_with(".import_namespace.signature")
            {
                let Some(local) = source_text(source, fact.span())
                    .and_then(|name| canonical_ecmascript_identifier(name, maximum))
                else {
                    return Ok(None);
                };
                bindings.push(if label.ends_with(".import_default.signature") {
                    ImportBinding::Named {
                        local: local.into_owned(),
                        imported: "default".to_owned(),
                    }
                } else {
                    ImportBinding::Namespace {
                        local: local.into_owned(),
                    }
                });
            } else if label.ends_with(".import_specifier.signature") {
                let mut local = None;
                let mut imported = None;
                for (child_index, child) in self.within(fact.span()).enumerate() {
                    check_periodically(child_index, cancellation)?;
                    if structural_entity_kind(child) == Some(EntityKind::Import) {
                        let Some(name) = source_text(source, child.span())
                            .and_then(|name| canonical_ecmascript_identifier(name, maximum))
                        else {
                            return Ok(None);
                        };
                        if local.replace(name).is_some() {
                            return Ok(None);
                        }
                    } else if child
                        .syntax_kind()
                        .as_str()
                        .ends_with(".import_name.signature")
                    {
                        let Some(text) = source_text(source, child.span()) else {
                            return Ok(None);
                        };
                        let name =
                            if let Some(name) = canonical_ecmascript_identifier(text, maximum) {
                                name.into_owned()
                            } else {
                                let Some(name) = string_literal::decode(text, cancellation)? else {
                                    return Ok(None);
                                };
                                name
                            };
                        if imported.replace((child.span(), name)).is_some() {
                            return Ok(None);
                        }
                    }
                }
                let (Some(local), Some((span, imported))) = (local, imported) else {
                    return Ok(None);
                };
                reference_names.insert(span, imported.clone());
                bindings.push(ImportBinding::Named {
                    local: local.into_owned(),
                    imported,
                });
            }
        }
        let Some(module) = module else {
            return Ok(None);
        };
        if bindings.is_empty() {
            bindings.push(ImportBinding::SideEffect);
        }
        Ok(Some(ParsedImport {
            module,
            bindings,
            type_only,
            reference_names,
        }))
    }
}

#[cfg(test)]
mod tests {
    use rootlight_adapter_sdk::SyntaxKindLabel;

    use super::*;

    #[test]
    fn native_call_scheduling_never_falls_back_or_admits_type_only_bindings() {
        let source = "import {Run} from './dep'; Run();";
        let file = FileId::from_bytes([1; 20]);
        let facts = [
            SyntaxFact::new(
                1,
                None,
                SyntaxFactKind::Import,
                SourceSpan::new(
                    file,
                    0,
                    u64::try_from(source.find(';').unwrap() + 1).unwrap(),
                )
                .unwrap(),
                0,
                SyntaxKindLabel::new("typescript.native_import.import").unwrap(),
            ),
            SyntaxFact::new(
                2,
                None,
                SyntaxFactKind::Occurrence,
                SourceSpan::new(
                    file,
                    u64::try_from(source.rfind("Run").unwrap()).unwrap(),
                    u64::try_from(source.len() - 1).unwrap(),
                )
                .unwrap(),
                0,
                SyntaxKindLabel::new("typescript.call").unwrap(),
            ),
            SyntaxFact::new(
                3,
                None,
                SyntaxFactKind::Occurrence,
                SourceSpan::new(
                    file,
                    u64::try_from(source.rfind("Run").unwrap()).unwrap(),
                    u64::try_from(source.rfind("Run").unwrap() + "Run".len()).unwrap(),
                )
                .unwrap(),
                0,
                SyntaxKindLabel::new("typescript.call_name").unwrap(),
            ),
        ];
        let by_id = facts.iter().map(|fact| (fact.local_id(), fact)).collect();
        let names =
            scheduling::SchedulingNames::new(&facts, source.as_bytes(), 1024, &Cancellation::new())
                .unwrap();
        let schedule = |imports: &BTreeMap<u64, ParsedImport>| {
            imported_call_syntax_fact_groups(
                SemanticProjectLanguage::TypeScript,
                source.as_bytes(),
                &by_id,
                &terminal_call_names(&facts),
                &BTreeSet::new(),
                imports,
                Some(&names),
            )
        };
        assert!(schedule(&BTreeMap::new()).is_empty());
        let mut imports = BTreeMap::from([(
            1,
            ParsedImport {
                module: "./dep".to_owned(),
                bindings: vec![ImportBinding::Named {
                    local: "Run".to_owned(),
                    imported: "Run".to_owned(),
                }],
                type_only: BTreeSet::new(),
                reference_names: BTreeMap::new(),
            },
        )]);
        let groups = schedule(&imports);
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].call_ids, [2]);
        assert_eq!(groups[0].import_id, 1);
        imports
            .get_mut(&1)
            .unwrap()
            .type_only
            .insert("Run".to_owned());
        assert!(schedule(&imports).is_empty());
    }

    #[test]
    fn runtime_import_bindings_preserve_only_value_capable_names() {
        let import = ParsedImport {
            module: "./dep".to_owned(),
            bindings: vec![
                ImportBinding::Named {
                    local: "Typed".to_owned(),
                    imported: "Item".to_owned(),
                },
                ImportBinding::Namespace {
                    local: "Types".to_owned(),
                },
                ImportBinding::Named {
                    local: "Value".to_owned(),
                    imported: "Item".to_owned(),
                },
                ImportBinding::Namespace {
                    local: "Values".to_owned(),
                },
            ],
            type_only: BTreeSet::from(["Typed".to_owned(), "Types".to_owned()]),
            reference_names: BTreeMap::new(),
        };
        assert_eq!(
            import.runtime_bindings().collect::<Vec<_>>(),
            [&import.bindings[2], &import.bindings[3]]
        );
    }
}
