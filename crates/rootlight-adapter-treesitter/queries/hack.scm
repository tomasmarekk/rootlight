; Hack declarations require exact written names and native owner admission.
; Other syntax supplies scoped gaps without speculative use or call bindings.
(script) @root @module @signature
(namespace_declaration) @scope @declaration @signature
(namespace_declaration name: (qualified_identifier) @definition)
(class_declaration) @scope @declaration @signature
(class_declaration name: (_) @definition)
(interface_declaration) @scope @declaration @signature
(interface_declaration name: (identifier) @definition)
(function_declaration) @scope @declaration @signature
(function_declaration name: (identifier) @definition)
(method_declaration) @scope @declaration @signature
(method_declaration name: (identifier) @definition)
(trait_declaration) @signature
(enum_declaration) @signature
(enum_class_declaration) @signature
(abstract_enum_class_declaration) @signature
(alias_declaration) @signature
(const_declaration) @signature
(property_declaration) @signature
(type_const_declaration) @signature
(context_const_declaration) @signature
(xhp_attribute_declaration) @signature
(xhp_category_declaration) @signature
(xhp_children_declaration) @signature
(parameters) @signature
(type_parameters) @signature
(use_statement) @signature
(trait_use_clause) @signature
(attribute_modifier) @signature
(expression_statement) @signature
(return_statement) @signature
(throw_statement) @signature
(if_statement) @signature
(switch_statement) @signature
(for_statement) @signature
(foreach_statement) @signature
(while_statement) @signature
(do_statement) @signature
(try_statement) @signature
(using_statement) @signature
(concurrent_statement) @signature
(comment) @comment
(xhp_comment) @comment
