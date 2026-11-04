; Native declarations require the ActionScript owner and name proof in the helper.
; Remaining syntax supplies scoped gaps rather than unproved use or call facts.
(program) @root @module @signature
(package_declaration) @scope @declaration @signature
(package_declaration name: (_) @definition)
(class_declaration) @scope @declaration @signature
(class_declaration name: (_) @definition)
(interface_declaration) @scope @declaration @signature
(interface_declaration name: (identifier) @definition)
(function_declaration) @scope @declaration @signature
(function_declaration name: [(identifier) "get" "set"] @definition)
(method_declaration) @scope @declaration @signature
(method_declaration name: [(identifier) "get" "set"] @definition)
(function_parameters) @signature
(variable_declaration) @signature
(constant_declaration) @signature
(namespace_declaration) @signature
(import_statement) @signature
(annotation) @signature
(expression_statement) @signature
(return_statement) @signature
(throw_statement) @signature
(if_statement) @signature
(switch_statement) @signature
(for_statement) @signature
(for_in_statement) @signature
(for_each_in_statement) @signature
(while_statement) @signature
(do_statement) @signature
(try_statement) @signature
(with_statement) @signature
(line_comment) @comment
(block_comment) @comment
